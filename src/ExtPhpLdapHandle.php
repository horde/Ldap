<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use LDAP\Connection;

/**
 * Handle owned by {@see ExtPhpLdapAdapter}
 *
 * This is strictly for the raw \LDAP\Connection.
 *
 * @internal
 */
final class ExtPhpLdapHandle implements LdapHandle
{
    private readonly string $id;

    public function __construct(
        public readonly Connection $connection,
        private readonly string $host,
        private readonly int $protocolVersion,
        private readonly bool $tlsActive,
    ) {
        $this->id = bin2hex(random_bytes(8));
    }

    public function id(): string
    {
        return $this->id;
    }

    public function host(): string
    {
        return $this->host;
    }

    public function protocolVersion(): int
    {
        return $this->protocolVersion;
    }

    public function isTlsActive(): bool
    {
        return $this->tlsActive;
    }
}
