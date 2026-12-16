<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Server metadata: The root DSE and the subschema.
 */
interface LdapSchemaProvider
{
    /**
     * Reads the root DSE including operational attributes.
     * Cached per actual connection. Pass $refresh to force a new read.
     */
    public function rootDse(LdapBindContext $bind, bool $refresh = false): LdapRootDse;

    /**
     * Reads the subschema referenced by the root DSE.
     * Pass $refresh to force a new read.
     */
    public function schema(LdapBindContext $bind, bool $refresh = false): LdapSchema;

    /**
     * Forgets everything cached. Subsequent reads arrive at the server.
     */
    public function reset(): void;
}
