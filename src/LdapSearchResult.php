<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Jan Wagner, Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use ArrayIterator;
use Countable;
use IteratorAggregate;

/**
 * One page or the whole result of a search.
 *
 * Holds the query that produced it.
 *
 * @implements IteratorAggregate<int, LdapEntry>
 */
final readonly class LdapSearchResult implements Countable, IteratorAggregate
{
    /**
     * @param list<LdapEntry> $entries
     * @param list<string> $referrals
     */
    public function __construct(
        public LdapQuery $query,
        public array $entries = [],
        public array $referrals = [],
        public string $nextCookie = '',
        public bool $sizeLimitExceeded = false,
        public ?string $connectionId = null,
        public ?int $sortResult = null,
    ) {}

    /**
     * True if the server reported it sorted this result (RFC 2891 sortResult
     * success). False when no sort was requested or the server did not sort.
     */
    public function isSorted(): bool
    {
        return $this->sortResult === 0;
    }

    public function count(): int
    {
        return count($this->entries);
    }

    /**
     * @return ArrayIterator<int, LdapEntry>
     */
    public function getIterator(): ArrayIterator
    {
        return new ArrayIterator($this->entries);
    }

    public function isEmpty(): bool
    {
        return $this->entries === [];
    }

    public function first(): ?LdapEntry
    {
        return $this->entries[0] ?? null;
    }

    /**
     * @return list<LdapDn>
     */
    public function dns(): array
    {
        return array_map(static fn(LdapEntry $e): LdapDn => $e->dn(), $this->entries);
    }

    public function hasMorePages(): bool
    {
        return $this->nextCookie !== '';
    }

    /**
     * Query for the following page, or null on the last page.
     */
    public function nextPageQuery(): ?LdapQuery
    {
        if (!$this->hasMorePages()) {
            return null;
        }

        return $this->query->withPage(
            $this->query->page->advanced($this->nextCookie, $this->connectionId),
        );
    }
}
