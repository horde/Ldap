<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Position of a query inside a paged result set (RFC 2696).
 *
 * The cookie is only valid on the connection that issued it. To survive a lost
 * connection the number of pages already turned is tracked as well.
 *
 * The query can be replayed up to the same position on a new connection.
 */
final readonly class LdapPageState
{
    public function __construct(
        public string $cookie = '',
        public int $pagesTurned = 0,
        public ?string $connectionId = null,
    ) {}

    public function isFirstPage(): bool
    {
        return $this->pagesTurned === 0;
    }

    /**
     * State after receiving a page that answered with the given cookie.
     */
    public function advanced(string $cookie, ?string $connectionId): self
    {
        return new self($cookie, $this->pagesTurned + 1, $connectionId);
    }

    /**
     * Same position, cookie forgotten or invalid. The page count is
     * kept for replay.
     */
    public function detached(): self
    {
        return new self('', $this->pagesTurned, null);
    }
}
