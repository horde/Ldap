<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * LDAP protocol operations.
 *
 * Implementations translate to a concrete transport (currently only ext-ldap or a mock)
 * and throw {@see LdapException} subclasses.
 * A lost transport results in {@see LdapConnectionLostException}.
 */
interface LdapAdapter
{
    /**
     * Opens a transport to one host (including TLS setup).
     *
     * @throws LdapConnectionException
     */
    public function connect(LdapConnectionConfig $config, string $host): LdapHandle;

    public function disconnect(LdapHandle $handle): void;

    /**
     * @throws LdapBindException
     */
    public function bind(LdapHandle $handle, LdapBindContext $context): void;

    /**
     * Executes one search request. For paged queries, exactly one page is
     * fetched along with the cookie in the query's page state.
     */
    public function search(LdapHandle $handle, LdapQuery $query): LdapSearchResult;

    public function add(LdapHandle $handle, LdapAddRequest $request): void;

    public function modify(LdapHandle $handle, LdapModifyRequest $request): void;

    public function delete(LdapHandle $handle, LdapDeleteRequest $request): void;

    public function modifyDn(LdapHandle $handle, LdapModifyDNRequest $request): void;
}
