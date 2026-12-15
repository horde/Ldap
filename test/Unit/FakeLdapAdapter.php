<?php

declare(strict_types=1);

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapAdapter;
use Horde\Ldap\LdapBindContext;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapConnectionLostException;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapHandle;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapRootDse;
use Horde\Ldap\LdapSearchResult;
use LogicException;

/**
 * In-memory adapter that records calls and serves a fixed entry list with
 * connection-bound paging cookies.
 */
final class FakeLdapAdapter implements LdapAdapter
{
    /** @var list<string> */
    public array $calls = [];

    /** Number of upcoming search calls that fail with a lost connection. */
    public int $failSearches = 0;

    /** Makes add() fail with "entry already exists". */
    public bool $entryExists = false;

    public int $rootDseReads = 0;

    /** Served for base "cn=Subschema". */
    public ?LdapEntry $schemaEntry = null;

    public int $schemaReads = 0;

    /** @var array<string, list<LdapEntry>> normalized base DN (prefixed 'one:' for one-level searches) => entries served. If set single level searches default to no children */
    public array $byBase = [];

    /** Result code for which modifyDn() fails. Null to succeed. */
    public ?int $failModifyDn = null;

    /** Exact DN whose add() fails with "already exists". Null will succeed. */
    public ?string $failAddAt = null;

    /** Host whose bind() fails as a lost connection. Null to succeed. */
    public ?string $failBindHost = null;

    /** Exact DN whose delete() fails with UnwillingToPerform. Null to succeed. */
    public ?string $failDeleteAt = null;

    private int $connections = 0;

    /** @var array<string, int> cookie => offset, per connection id */
    private array $cookies = [];

    /**
     * @param list<LdapEntry> $entries
     */
    public function __construct(public array $entries = []) {}

    public function connect(LdapConnectionConfig $config, string $host): LdapHandle
    {
        $this->calls[] = 'connect ' . $host;
        $id = 'conn' . ++$this->connections;

        return new class ($id, $host) implements LdapHandle {
            public function __construct(private string $id, private string $host) {}

            public function id(): string
            {
                return $this->id;
            }

            public function host(): string
            {
                return $this->host;
            }

            public function protocolVersion(): int
            {
                return 3;
            }

            public function isTlsActive(): bool
            {
                return false;
            }
        };
    }

    public function disconnect(LdapHandle $handle): void
    {
        $this->calls[] = 'disconnect ' . $handle->id();
    }

    public function bind(LdapHandle $handle, LdapBindContext $context): void
    {
        // The readable display name. The credential-aware identity() with its
        // fingerprint suffix is a rebind-gating detail, not log material.
        $this->calls[] = 'bind ' . $context;
        if ($handle->host() === $this->failBindHost) {
            throw new LdapConnectionLostException('lost during bind');
        }
    }

    public function search(LdapHandle $handle, LdapQuery $query): LdapSearchResult
    {
        $this->calls[] = 'search ' . $handle->id() . ' page=' . $query->page->pagesTurned;
        if ($this->failSearches > 0) {
            $this->failSearches--;
            throw new LdapConnectionLostException('lost');
        }
        if ($this->schemaEntry !== null && $query->base->equals('cn=Subschema')) {
            $this->schemaReads++;

            return new LdapSearchResult($query, [$this->schemaEntry], connectionId: $handle->id());
        }
        $key = ($query->scope === \Horde\Ldap\SearchScope::Base ? '' : 'one:') . $query->base->normalized();
        if (isset($this->byBase[$key]) || ($query->scope !== \Horde\Ldap\SearchScope::Base && $this->byBase !== [])) {
            return new LdapSearchResult($query, $this->byBase[$key] ?? [], connectionId: $handle->id());
        }
        if ($query->base->isEmpty()) {
            $this->rootDseReads++;

            return new LdapSearchResult($query, [new LdapEntry(LdapDn::root(), [
                'namingContexts' => ['dc=example,dc=com'],
                'supportedControl' => [LdapRootDse::OID_PAGED_RESULTS],
                'supportedLDAPVersion' => ['2', '3'],
                'supportedSASLMechanisms' => ['EXTERNAL', 'GSSAPI'],
                'subschemaSubentry' => ['cn=Subschema'],
            ])], connectionId: $handle->id());
        }
        if ($query->pageSize === null) {
            return new LdapSearchResult($query, $this->entries, connectionId: $handle->id());
        }
        $offset = 0;
        if ($query->page->cookie !== '') {
            $offset = $this->cookies[$handle->id() . ':' . $query->page->cookie] ?? throw new LogicException('foreign cookie');
        }
        $slice = array_slice($this->entries, $offset, $query->pageSize);
        $next = $offset + $query->pageSize;
        $cookie = '';
        if ($next < count($this->entries)) {
            $cookie = 'c' . $next;
            $this->cookies[$handle->id() . ':' . $cookie] = $next;
        }

        return new LdapSearchResult($query, $slice, nextCookie: $cookie, connectionId: $handle->id());
    }

    public function add(LdapHandle $handle, LdapAddRequest $request): void
    {
        $this->calls[] = 'add ' . $request->dn;
        if ($this->entryExists || (string) $request->dn === $this->failAddAt) {
            throw new \Horde\Ldap\LdapAlreadyExistsException('exists', 68);
        }
    }

    public function modify(LdapHandle $handle, LdapModifyRequest $request): void
    {
        $this->calls[] = 'modify ' . $request->dn;
    }

    public function delete(LdapHandle $handle, LdapDeleteRequest $request): void
    {
        $this->calls[] = 'delete ' . $request->dn;
        if ((string) $request->dn === $this->failDeleteAt) {
            throw \Horde\Ldap\LdapOperationException::fromCode(
                \Horde\Ldap\LdapResultCode::UnwillingToPerform->value,
                'refused',
            );
        }
    }

    public function modifyDn(LdapHandle $handle, LdapModifyDNRequest $request): void
    {
        $this->calls[] = 'modifyDn ' . $request->oldDn . ' -> ' . $request->newDn;
        if ($this->failModifyDn !== null) {
            throw \Horde\Ldap\LdapOperationException::fromCode($this->failModifyDn, 'refused');
        }
    }

    public static function entry(string $uid): LdapEntry
    {
        return new LdapEntry(LdapDn::fromString("uid=$uid,dc=example,dc=com"), ['uid' => [$uid]]);
    }
}
