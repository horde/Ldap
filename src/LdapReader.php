<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Generator;

/**
 * Readonly access to entries. Use this when only
 * searching or reading entries.
 *
 * The methods form a ladder:
 * - search() returns one page
 * - pages() iterates pages with their metadata and resumable cursor
 * - entries() flattens all pages into a list of entries.
 */
interface LdapReader
{
    /**
     * Fetches one page or the whole result if the query is not paged.
     * If the result is too large it gets truncated by the server's limits.
     */
    public function search(LdapQuery $query, LdapBindContext $bind): LdapSearchResult;

    /**
     * Iterates over pages starting with the page state in the query.
     *
     * @return Generator<int, LdapSearchResult>
     */
    public function pages(LdapQuery $query, LdapBindContext $bind): Generator;

    /**
     * Iterates over all entries across pages.
     *
     * @return Generator<int, LdapEntry>
     */
    public function entries(LdapQuery $query, LdapBindContext $bind): Generator;

    /**
     *
     * @param list<string> $attributes
     */
    public function find(LdapDn|string $dn, LdapBindContext $bind, array $attributes = []): ?LdapEntry;

    public function exists(LdapDn|string $dn, LdapBindContext $bind): bool;
}
