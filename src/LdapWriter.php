<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Primitive write operations on single entries. Each call is one request except fallbacks.
 */
interface LdapWriter
{
    /**
     * Adds an entry. Optionally validated against the server schema.
     */
    public function add(LdapEntryModel $model, LdapBindContext $bind, ?bool $validateSchema = null): void;

    /**
     * Adds the entry or modifies the existing one. Throws
     * only if both fail.
     */
    public function addOrModify(LdapAddOrModify $request, LdapBindContext $bind): void;

    public function modify(LdapModifyRequest $request, LdapBindContext $bind): void;

    public function delete(LdapDeleteRequest $request, LdapBindContext $bind): void;

    public function modifyDn(LdapModifyDNRequest $request, LdapBindContext $bind): void;
}
