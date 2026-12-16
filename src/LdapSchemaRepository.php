<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Reads and caches server metadata.
 *
 * The root DSE is cached per physical connection (re-read after a reconnect)
 * The parsed schema is cached for the lifetime of this repository.
 * Both caches can be bypassed with $refresh.
 */
final class LdapSchemaRepository implements LdapSchemaProvider
{
    private ?LdapRootDse $rootDse = null;
    private ?string $rootDseConnection = null;
    private ?LdapSchema $schema = null;

    public function __construct(
        private readonly LdapConnection $connection,
        private readonly LdapReader $reader,
        private readonly LdapClientOptions $options,
    ) {}

    /**
     * Reads the root DSE including operational attributes. Cached per
     * actual connection. Passing $refresh forces a new read.
     *
     * @throws LdapStrictModeException if the server returns no root DSE and
     *     the client is strict.
     */
    public function rootDse(LdapBindContext $bind, bool $refresh = false): LdapRootDse
    {
        $this->connection->handle();
        if (!$refresh && $this->rootDse !== null && $this->rootDseConnection === $this->connection->id()) {
            return $this->rootDse;
        }
        $entry = $this->reader->find(LdapDn::root(), $bind, ['*', '+']);
        // Capture the id of the connection the entry was actually read on.
        $id = $this->connection->id();
        if ($entry === null) {
            if ($this->options->strict) {
                throw new LdapStrictModeException('Server did not return a root DSE');
            }
            $entry = new LdapEntry(LdapDn::root());
        }
        $this->rootDseConnection = $id;

        return $this->rootDse = new LdapRootDse($entry);
    }

    /**
     * Reads the subschema referenced by the root DSE. Cached for the lifetime
     * of the repository. Passing $refresh forces a new read.
     *
     * Strict mode throws if the server advertises no readable subschema.
     * Lenient mode returns an empty schema and ignores unparsable definitions.
     */
    public function reset(): void
    {
        $this->rootDse = null;
        $this->rootDseConnection = null;
        $this->schema = null;
    }

    public function schema(LdapBindContext $bind, bool $refresh = false): LdapSchema
    {
        if (!$refresh && $this->schema !== null) {
            return $this->schema;
        }
        $dn = $this->rootDse($bind, $refresh)->subschemaSubentry();
        $entry = $dn === null ? null : $this->reader->find($dn, $bind, ['attributeTypes', 'objectClasses', 'matchingRules', 'ldapSyntaxes']);
        if ($entry === null) {
            if ($this->options->strict) {
                throw new LdapStrictModeException('Server does not provide a readable subschema');
            }

            return $this->schema = new LdapSchema();
        }

        return $this->schema = LdapSchema::fromEntry($entry, skipInvalid: !$this->options->strict);
    }
}
