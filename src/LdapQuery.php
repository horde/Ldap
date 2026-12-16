<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * Immutable search description. Every with* method returns a new instance.
 */
final readonly class LdapQuery
{
    /**
     * @param list<string> $attributes Empty means all user attributes.
     * @param list<LdapSortKey> $sort Server-side sort keys (RFC 2891) most significant first.
     * @param bool $sortCritical Fail the search if the server cannot sort.
     */
    public function __construct(
        public LdapDn $base,
        public LdapFilter $filter,
        public SearchScope $scope = SearchScope::Subtree,
        public array $attributes = [],
        public int $sizeLimit = 0,
        public int $timeLimit = 0,
        public DerefMode $deref = DerefMode::Never,
        public bool $attributesOnly = false,
        public ?int $pageSize = null,
        public LdapPageState $page = new LdapPageState(),
        public array $sort = [],
        public bool $sortCritical = true,
    ) {}

    public static function in(LdapDn|string $base, ?LdapFilter $filter = null): self
    {
        return new self(
            base: $base instanceof LdapDn ? $base : LdapDn::fromString($base),
            filter: $filter ?? LdapFilter::any(),
        );
    }

    public function where(LdapFilter $filter): self
    {
        return $this->with(filter: $filter);
    }

    public function andWhere(LdapFilter $filter): self
    {
        return $this->with(filter: LdapFilter::allOf($this->filter, $filter));
    }

    public function scope(SearchScope $scope): self
    {
        return $this->with(scope: $scope);
    }

    public function select(string ...$attributes): self
    {
        return $this->with(attributes: array_values($attributes));
    }

    public function limit(int $sizeLimit): self
    {
        if ($sizeLimit < 0) {
            throw new InvalidArgumentException('Size limit must not be negative');
        }

        return $this->with(sizeLimit: $sizeLimit);
    }

    public function timeout(int $seconds): self
    {
        if ($seconds < 0) {
            throw new InvalidArgumentException('Time limit must not be negative');
        }

        return $this->with(timeLimit: $seconds);
    }

    public function deref(DerefMode $deref): self
    {
        return $this->with(deref: $deref);
    }

    public function attributesOnly(bool $attributesOnly = true): self
    {
        return $this->with(attributesOnly: $attributesOnly);
    }

    /**
     * Requests server side sorting (RFC 2891).
     *
     * Keys may be LdapSortKey objects or attribute names.
     * A leading "-" on a name means descending.
     *
     * Replaces any previous sort.
     *
     * With paging the sort is sent with every page request.
     *
     * Example: ->sortBy('sn', '-givenName')
     */
    public function sortBy(LdapSortKey|string ...$keys): self
    {
        return $this->with(sort: array_map(
            static fn(LdapSortKey|string $key): LdapSortKey => $key instanceof LdapSortKey ? $key : LdapSortKey::parse($key),
            array_values($keys),
        ));
    }

    public function sortCritical(bool $critical = true): self
    {
        return $this->with(sortCritical: $critical);
    }

    /**
     * Enables Simple Paged Results (RFC 2696). Resets the page position.
     */
    public function paged(int $pageSize): self
    {
        if ($pageSize < 1) {
            throw new InvalidArgumentException('Page size must be positive');
        }

        return $this->with(pageSize: $pageSize, page: new LdapPageState());
    }

    public function isPaged(): bool
    {
        return $this->pageSize !== null;
    }

    public function withPage(LdapPageState $page): self
    {
        return $this->with(page: $page);
    }

    /**
     * The first page of this query. Wipes existing cookie.
     */
    public function rewound(): self
    {
        return $this->with(page: new LdapPageState());
    }

    private function with(mixed ...$changes): self
    {
        return new self(...[...get_object_vars($this), ...$changes]);
    }
}
