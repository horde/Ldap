<?php

declare(strict_types=1);

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapAddOrModify;
use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapConnectionLostException;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapEntryManager;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapOperationException;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapQueryRunner;
use Horde\Ldap\LdapRootDse;
use Horde\Ldap\LdapSaslBind;
use Horde\Ldap\LdapSchemaRepository;
use Horde\Ldap\LdapStrictModeException;
use Horde\Ldap\ModifyOperation;
use Horde\Ldap\NonAtomicMovePolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use InvalidArgumentException;

#[CoversClass(LdapClient::class)]
#[CoversClass(LdapClientOptions::class)]
#[CoversClass(LdapQueryRunner::class)]
#[CoversClass(LdapSchemaRepository::class)]
#[CoversClass(LdapEntryManager::class)]
#[CoversClass(LdapConnection::class)]
#[CoversClass(LdapQuery::class)]
#[CoversClass(LdapModifyRequest::class)]
#[CoversClass(LdapModifyDNRequest::class)]
#[CoversClass(LdapAddRequest::class)]
#[CoversClass(LdapAddOrModify::class)]
#[CoversClass(LdapRootDse::class)]
#[CoversClass(NonAtomicMovePolicy::class)]
class LdapClientTest extends TestCase
{
    private FakeLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FakeLdapAdapter(array_map(
            FakeLdapAdapter::entry(...),
            ['a', 'b', 'c', 'd', 'e'],
        ));
    }

    private function client(bool $strict = true, int $retries = 1): LdapClient
    {
        return LdapClient::over(
            new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test', maxRetries: $retries)),
            new LdapClientOptions(strict: $strict),
        );
    }

    public function testConnectionIsLazyAndBindIsGated(): void
    {
        $client = $this->client();
        $this->assertSame([], $this->adapter->calls);
        $this->assertFalse($client->connection()->isConnected());

        $admin = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'x');
        $query = LdapQuery::in('dc=example,dc=com');
        $client->search($query, $admin);
        $client->search($query, $admin);
        $this->assertTrue($client->connection()->isBoundTo($admin));
        $this->assertSame(
            ['connect ldap.test', 'bind cn=admin,dc=example,dc=com'],
            array_values(array_filter($this->adapter->calls, fn($c) => !str_starts_with($c, 'search'))),
        );

        $client->search($query, new LdapSaslBind('EXTERNAL', authcId: 'svc'));
        $lastBind = $client->connection()->lastBind();
        $this->assertSame(
            'sasl:EXTERNAL:svc',
            (string) $lastBind,
            'Display name is the plain, fingerprint-free identity',
        );
        $this->assertMatchesRegularExpression(
            '/^sasl:EXTERNAL:svc#[0-9a-f]{12}$/',
            $lastBind->identity(),
            'Identity extends the display name with a short credential fingerprint',
        );
        $this->assertFalse($client->connection()->isBoundTo($admin));
    }

    public function testPagingIteratesAllEntries(): void
    {
        $query = LdapQuery::in('dc=example,dc=com')->paged(2);
        $uids = [];
        foreach ($this->client()->entries($query, LdapPasswordBind::anonymous()) as $entry) {
            $uids[] = $entry->first('UID');
        }
        $this->assertSame(['a', 'b', 'c', 'd', 'e'], $uids);
    }

    public function testLostConnectionRewindsToTurnedPage(): void
    {
        $client = $this->client();
        $bind = LdapPasswordBind::anonymous();
        $first = $client->search(LdapQuery::in('dc=example,dc=com')->paged(2), $bind);
        $second = $client->search($first->nextPageQuery(), $bind);
        $this->assertSame(2, $second->nextPageQuery()->page->pagesTurned);

        $this->adapter->calls = [];
        $this->adapter->failSearches = 1;
        $client->connection()->disconnect();
        $third = $client->search($second->nextPageQuery(), $bind);

        $this->assertSame(['e'], array_map(fn(LdapEntry $e) => $e->first('uid'), $third->entries));
        $this->assertContains('search conn2 page=0', $this->adapter->calls);
        $this->assertNull($third->nextPageQuery());
    }

    public function testRetryGivesUpAfterMaxRetries(): void
    {
        $this->adapter->failSearches = 2;
        $this->expectException(LdapConnectionLostException::class);
        $this->client(retries: 1)->search(LdapQuery::in('dc=example,dc=com'), LdapPasswordBind::anonymous());
    }

    public function testConnectionFailoverAdvancesAfterBindConnectionLoss(): void
    {
        $this->adapter->failBindHost = 'ldap.one';
        $connection = new LdapConnection(
            $this->adapter,
            new LdapConnectionConfig(['ldap.one', 'ldap.two']),
        );
        $client = LdapClient::over($connection, new LdapClientOptions());

        $client->search(LdapQuery::in('dc=example,dc=com'), LdapPasswordBind::anonymous());

        $this->assertSame(
            ['connect ldap.one', 'bind ', 'connect ldap.two', 'bind '],
            array_values(array_filter(
                $this->adapter->calls,
                static fn(string $call): bool => str_starts_with($call, 'connect ') || str_starts_with($call, 'bind '),
            )),
        );
    }

    public function testStrictModeRejectsEmptyModifyAndMissingObjectClass(): void
    {
        $bind = LdapPasswordBind::anonymous();
        $dn = LdapDn::fromString('uid=a,dc=example,dc=com');
        try {
            $this->client()->modify(LdapModifyRequest::for($dn), $bind);
            $this->fail('expected strict exception');
        } catch (LdapStrictModeException) {
        }
        $this->expectException(LdapStrictModeException::class);
        $this->client()->add(new LdapEntry($dn, ['uid' => ['a']]), $bind);
    }

    public function testLenientModeIgnoresEmptyModify(): void
    {
        $this->client(strict: false)->modify(
            LdapModifyRequest::for('uid=a,dc=example,dc=com'),
            LdapPasswordBind::anonymous(),
        );
        $this->assertSame([], $this->adapter->calls);
    }

    public function testModifyRequestFromDiff(): void
    {
        $current = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['cn' => ['A'], 'mail' => ['a@x'], 'sn' => ['S']]);
        $desired = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['cn' => ['A'], 'mail' => ['b@x'], 'ou' => ['o']]);
        $request = LdapModifyRequest::fromDiff($current, $desired, deleteMissing: true);

        $ops = array_map(fn($m) => $m->operation->value . ':' . $m->attribute, $request->modifications);
        $this->assertSame(['replace:mail', 'replace:ou', 'delete:sn'], $ops);
        $this->assertSame(ModifyOperation::Replace, $request->modifications[0]->operation);
    }

    public function testModifyDnComputesParentChange(): void
    {
        $rename = new LdapModifyDNRequest('uid=a,ou=x,dc=e', 'uid=b,ou=x,dc=e');
        $this->assertNull($rename->newParent);
        $this->assertSame('uid=b', $rename->newRdn);

        $move = new LdapModifyDNRequest('uid=a,ou=x,dc=e', 'uid=a,ou=y,dc=e');
        $this->assertSame('ou=y,dc=e', (string) $move->newParent);
    }

    public function testAddOrModifyFallsBackToReplacingNonRdnAttributes(): void
    {
        $this->adapter->entryExists = true;
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['objectClass' => ['top'], 'uid' => ['a'], 'cn' => ['A']]);
        $request = new LdapAddOrModify($entry);
        $this->assertSame(['objectClass', 'cn'], array_map(fn($m) => $m->attribute, $request->modifyRequest()->modifications));

        $this->client()->addOrModify($request, LdapPasswordBind::anonymous());
        $this->assertContains('add uid=a,dc=x', $this->adapter->calls);
        $this->assertContains('modify uid=a,dc=x', $this->adapter->calls);
    }

    public function testAddOrModifyOnlyAddsWhenFree(): void
    {
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['objectClass' => ['top'], 'uid' => ['a']]);
        $this->client()->addOrModify(new LdapAddOrModify($entry), LdapPasswordBind::anonymous());
        $this->assertNotContains('modify uid=a,dc=x', $this->adapter->calls);
    }

    public function testAddOrModifyThrowsWhenBothFail(): void
    {
        $this->adapter->entryExists = true;
        // only the RDN attribute: nothing to modify, so the add error surfaces
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['uid' => ['a']]);
        $this->expectException(\Horde\Ldap\LdapAlreadyExistsException::class);
        $this->client(strict: false)->addOrModify(new LdapAddOrModify($entry), LdapPasswordBind::anonymous());
    }

    public function testAddOrModifyDoesNotFallbackForStrictValidationFailure(): void
    {
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['uid' => ['a']]);

        $this->expectException(LdapStrictModeException::class);
        $this->client()->addOrModify(new LdapAddOrModify($entry), LdapPasswordBind::anonymous());
        $this->assertNotContains('modify uid=a,dc=x', $this->adapter->calls);
    }

    public function testRootDseCapabilitiesAndCaching(): void
    {
        $client = $this->client();
        $bind = LdapPasswordBind::anonymous();
        $dse = $client->rootDse($bind);

        $this->assertTrue($dse->supportsPaging());
        $this->assertTrue($dse->supportsVersion(3));
        $this->assertTrue($dse->supportsSaslMechanism('gssapi'));
        $this->assertFalse($dse->supportsExtension(LdapRootDse::OID_START_TLS));
        $this->assertSame('cn=Subschema', (string) $dse->subschemaSubentry());
        $this->assertSame(['dc=example,dc=com'], array_map('strval', $dse->namingContextDns()));

        $this->assertSame($dse, $client->rootDse($bind));
        $this->assertSame(1, $this->adapter->rootDseReads);

        $client->connection()->disconnect();
        $client->rootDse($bind);
        $this->assertSame(2, $this->adapter->rootDseReads);
    }

    public function testRootDseCacheSurvivesReconnectDuringRead(): void
    {
        // The first search fails with a lost connection, so execute()
        // transparently reconnects (yielding a fresh handle id) and retries.
        // The cache entry must be tagged with the id of the connection the DSE
        // was actually read on, not the one in effect before the read began;
        // otherwise the next call would see a mismatch and read again.
        $client = $this->client();
        $bind = LdapPasswordBind::anonymous();
        $this->adapter->failSearches = 1;

        $client->rootDse($bind);
        $this->assertSame(1, $this->adapter->rootDseReads);

        $this->assertSame(
            $client->rootDse($bind),
            $client->rootDse($bind),
            'Root DSE read after a reconnect must be cached against the live connection',
        );
        $this->assertSame(1, $this->adapter->rootDseReads, 'A cache hit must not trigger another read');
    }

    public function testQueryIsImmutable(): void
    {
        $base = LdapQuery::in('dc=e');
        $derived = $base->andWhere(LdapFilter::equals('uid', 'a*'))->limit(5)->paged(10);
        $this->assertSame(0, $base->sizeLimit);
        $this->assertSame('(&(objectClass=*)(uid=a\2a))', (string) $derived->filter);
        $this->assertSame(10, $derived->pageSize);
    }

    public function testMoveUsesModifyDn(): void
    {
        $new = $this->client()->move('uid=a,dc=example,dc=com', 'ou=x,dc=example,dc=com', LdapPasswordBind::anonymous());
        $this->assertSame('uid=a,ou=x,dc=example,dc=com', (string) $new);
        $this->assertContains('modifyDn uid=a,dc=example,dc=com -> uid=a,ou=x,dc=example,dc=com', $this->adapter->calls);
    }

    public function testMoveToSamePlaceIsStrictError(): void
    {
        $this->expectException(LdapStrictModeException::class);
        $this->client()->move('uid=a,dc=example,dc=com', 'dc=example,dc=com', LdapPasswordBind::anonymous());
    }

    public function testMoveBelowItselfIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->client()->move('ou=a,dc=e', 'ou=a,dc=e', LdapPasswordBind::anonymous(), newRdn: 'ou=b');
    }

    public function testRecursiveMoveFallsBackToCopyAndDeleteWhenPolicyAllows(): void
    {
        $this->adapter->failModifyDn = 66;
        $this->adapter->byBase = [
            'ou=a,dc=e' => [new LdapEntry(LdapDn::fromString('ou=a,dc=e'), ['objectClass' => ['organizationalUnit'], 'ou' => ['a']])],
        ];
        $client = $this->client();
        $client->move(
            'ou=a,dc=e',
            'dc=f',
            LdapPasswordBind::anonymous(),
            recursive: true,
            policy: NonAtomicMovePolicy::ClientSideCopyDelete,
        );
        $this->assertContains('add ou=a,dc=f', $this->adapter->calls);
        $this->assertContains('delete ou=a,dc=e', $this->adapter->calls);
    }

    public function testRecursiveMoveRefusesByDefault(): void
    {
        $this->adapter->failModifyDn = 66;
        $this->expectException(LdapOperationException::class);
        // recursive is requested, but with no policy the client default
        // (Refuse) must re-throw the server's refusal rather than emulate.
        $this->client()->move('ou=a,dc=e', 'dc=f', LdapPasswordBind::anonymous(), recursive: true);
    }

    public function testClientLevelPolicyEnablesFallback(): void
    {
        $this->adapter->failModifyDn = 66;
        $this->adapter->byBase = [
            'ou=a,dc=e' => [new LdapEntry(LdapDn::fromString('ou=a,dc=e'), ['objectClass' => ['organizationalUnit'], 'ou' => ['a']])],
        ];
        $client = LdapClient::over(
            new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test')),
            new LdapClientOptions(movePolicy: NonAtomicMovePolicy::ClientSideCopyDelete),
        );
        $client->move('ou=a,dc=e', 'dc=f', LdapPasswordBind::anonymous(), recursive: true);
        $this->assertContains('add ou=a,dc=f', $this->adapter->calls);
        $this->assertContains('delete ou=a,dc=e', $this->adapter->calls);
    }

    public function testNonRecursiveMoveRethrowsRefusalEvenWithPolicy(): void
    {
        $this->adapter->failModifyDn = 66;
        $this->expectException(LdapOperationException::class);
        // The emulation only makes sense for a subtree; a non-recursive move
        // re-throws regardless of policy, since there is nothing to copy.
        $this->client()->move(
            'ou=a,dc=e',
            'dc=f',
            LdapPasswordBind::anonymous(),
            policy: NonAtomicMovePolicy::ClientSideCopyDelete,
        );
    }

    public function testNonRecursiveMoveRethrowsRefusal(): void
    {
        $this->adapter->failModifyDn = 66;
        $this->expectException(LdapOperationException::class);
        $this->client()->move('ou=a,dc=e', 'dc=f', LdapPasswordBind::anonymous());
    }

    public function testCopyRewritesRdnAttribute(): void
    {
        $this->adapter->byBase['uid=a,dc=example,dc=com'] = [new LdapEntry(
            LdapDn::fromString('uid=a,dc=example,dc=com'),
            ['objectClass' => ['person'], 'uid' => ['a'], 'cn' => ['Al']],
        )];
        $this->assertSame('uid=z,dc=example,dc=com', (string) $this->client()->copy('uid=a,dc=example,dc=com', 'uid=z,dc=example,dc=com', LdapPasswordBind::anonymous()));
        $this->assertContains('add uid=z,dc=example,dc=com', $this->adapter->calls);
    }

    public function testCopyMissingSource(): void
    {
        $this->adapter->byBase['uid=q,dc=e'] = [];
        $this->assertNull($this->client(strict: false)->copy('uid=q,dc=e', 'uid=r,dc=e', LdapPasswordBind::anonymous()));
        $this->expectException(\Horde\Ldap\LdapNoSuchObjectException::class);
        $this->client()->copy('uid=q,dc=e', 'uid=r,dc=e', LdapPasswordBind::anonymous());
    }

    public function testRecursiveCopyWalksChildren(): void
    {
        $this->adapter->byBase = [
            'ou=a,dc=e' => [new LdapEntry(LdapDn::fromString('ou=a,dc=e'), ['objectClass' => ['top'], 'ou' => ['a']])],
        ];
        $this->adapter->byBase['one:ou=a,dc=e'] = [new LdapEntry(LdapDn::fromString('cn=kid,ou=a,dc=e'), ['objectClass' => ['top'], 'cn' => ['kid']])];
        $this->client()->copy('ou=a,dc=e', 'ou=a,dc=f', LdapPasswordBind::anonymous(), recursive: true);
        $this->assertSame(['add ou=a,dc=f', 'add cn=kid,ou=a,dc=f'], array_values(array_filter($this->adapter->calls, fn($c) => str_starts_with($c, 'add '))));
    }

    public function testCopyIntoOwnSubtreeIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->client()->copy('ou=a,dc=e', 'ou=b,ou=a,dc=e', LdapPasswordBind::anonymous(), recursive: true);
    }

    public function testAccessorsExposeTheDelegates(): void
    {
        $client = $this->client();
        $this->assertSame($client->isStrict(), $client->options()->strict);
        $this->assertNotSame($client, $client->queries());
        $this->assertInstanceOf(\Horde\Ldap\LdapReader::class, $client->queries());
        $this->assertInstanceOf(\Horde\Ldap\LdapWriter::class, $client->entryManager());
        $this->assertInstanceOf(\Horde\Ldap\LdapDirectoryManager::class, $client->directory());
        $this->assertInstanceOf(\Horde\Ldap\LdapSchemaProvider::class, $client->schemas());
    }

    public function testOptionsWithersDeriveCopies(): void
    {
        $base = new \Horde\Ldap\LdapClientOptions();
        $derived = $base->withStrict(false)->withValidateSchema(true)->withMovePolicy(NonAtomicMovePolicy::ClientSideCopyDelete);
        $this->assertTrue($base->strict);
        $this->assertFalse($base->validateSchema);
        $this->assertFalse($derived->strict);
        $this->assertTrue($derived->validateSchema);
        $this->assertSame(NonAtomicMovePolicy::ClientSideCopyDelete, $derived->movePolicy);
    }
}
