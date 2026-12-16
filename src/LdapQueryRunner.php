<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Generator;

/**
 * The read client
 *
 * Searches and single-entry lookups, paging and reconnect page-replay logic.
 *
 * Strict-mode behaviour (from {@see LdapClientOptions}):
 *
 * A search against a missing base object, a result truncated by the size limit or a result the
 * server could not sort raises {@see LdapStrictModeException} /
 * {@see LdapNoSuchObjectException}.
 *
 * Lenient mode yields an empty or partial result instead.
 */
final class LdapQueryRunner implements LdapReader
{
    public function __construct(
        private readonly LdapConnection $connection,
        private readonly LdapClientOptions $options,
    ) {}

    /**
     * Fetches one page or the whole result when the query is not paged.
     * A page whose cookie belongs to another connection is replayed from the
     * start up to the requested page.
     */
    public function search(LdapQuery $query, LdapBindContext $bind): LdapSearchResult
    {
        try {
            $result = $this->connection->execute(
                $bind,
                fn(LdapAdapter $adapter, LdapHandle $handle): LdapSearchResult
                    => $adapter->search($handle, $this->replayed($adapter, $handle, $query)),
            );
        } catch (LdapNoSuchObjectException $e) {
            if ($this->options->strict) {
                throw $e;
            }

            return new LdapSearchResult($query);
        }
        if ($this->options->strict && $result->sizeLimitExceeded) {
            throw new LdapStrictModeException(
                'Search result truncated by size limit (' . $query->sizeLimit . '); use paging or raise the limit',
            );
        }

        if ($this->options->strict && $query->sort !== [] && $result->sortResult !== null && $result->sortResult !== 0) {
            throw new LdapStrictModeException('Server could not sort the result by ' . implode(', ', $query->sort) . ' (sortResult ' . $result->sortResult . ')');
        }

        return $result;
    }

    /**
     * Iterates over pages starting with the page memorized in the query.
     *
     * @return Generator<int, LdapSearchResult>
     */
    public function pages(LdapQuery $query, LdapBindContext $bind): Generator
    {
        $next = $query;
        while ($next !== null) {
            $result = $this->search($next, $bind);
            yield $result;
            $next = $result->nextPageQuery();
        }
    }

    /**
     * Iterates over all entries across pages.
     *
     * @return Generator<int, LdapEntry>
     */
    public function entries(LdapQuery $query, LdapBindContext $bind): Generator
    {
        foreach ($this->pages($query, $bind) as $page) {
            yield from $page->entries;
        }
    }

    /**
     * Reads a single entry.
     *
     * Null if it does not exist.
     *
     * @param list<string> $attributes
     */
    public function find(LdapDn|string $dn, LdapBindContext $bind, array $attributes = []): ?LdapEntry
    {
        $query = LdapQuery::in($dn)->scope(SearchScope::Base)->select(...$attributes);
        try {
            return $this->connection->execute(
                $bind,
                fn(LdapAdapter $adapter, LdapHandle $handle): ?LdapEntry => $adapter->search($handle, $query)->first(),
            );
        } catch (LdapNoSuchObjectException) {
            return null;
        }
    }

    public function exists(LdapDn|string $dn, LdapBindContext $bind): bool
    {
        return $this->find($dn, $bind, ['1.1']) !== null;
    }

    /**
     * Returns a query valid for this handle. If the query's cookie was issued
     * by another connection it first replays the pages already turned on this one.
     */
    private function replayed(LdapAdapter $adapter, LdapHandle $handle, LdapQuery $query): LdapQuery
    {
        $page = $query->page;
        if ($page->pagesTurned === 0 || $page->connectionId === $handle->id()) {
            return $query;
        }
        $current = $query->rewound();
        for ($turned = 0; $turned < $page->pagesTurned; $turned++) {
            $next = $adapter->search($handle, $current)->nextPageQuery();
            if ($next === null) {
                throw new LdapStrictModeException(
                    'Result set ended while rewinding to page ' . $page->pagesTurned . ' after reconnect',
                );
            }
            $current = $next;
        }

        return $current;
    }
}
