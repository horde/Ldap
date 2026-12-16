<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * Immutable connection settings.
 */
final readonly class LdapConnectionConfig
{
    /** @var non-empty-list<string> */
    public array $hosts;

    /**
     * @param string|non-empty-list<string> $hosts Hosts tried in order (failover).
     */
    public function __construct(
        string|array $hosts = 'localhost',
        public int $port = 389,
        public TlsMode $tls = TlsMode::None,
        public int $protocolVersion = 3,
        public int $connectTimeout = 10,
        public int $networkTimeout = 0,
        public bool $followReferrals = false,
        public bool $tlsVerifyPeer = true,
        public ?string $tlsCaFile = null,
        public ?string $tlsCertFile = null,
        public ?string $tlsKeyFile = null,
        public int $maxRetries = 1,
    ) {
        $hosts = (array) $hosts;
        if ($hosts === []) {
            throw new InvalidArgumentException('At least one LDAP host is required');
        }
        if ($protocolVersion < 2 || $protocolVersion > 3) {
            throw new InvalidArgumentException('LDAP protocol version must be 2 or 3');
        }
        if ($tls === TlsMode::StartTls && $protocolVersion < 3) {
            throw new InvalidArgumentException('StartTLS requires LDAP protocol version 3');
        }
        $this->hosts = array_values($hosts);
    }

    public static function forHost(string $host, ?int $port = null, TlsMode $tls = TlsMode::None): self
    {
        return new self(
            hosts: $host,
            port: $port ?? ($tls === TlsMode::Ldaps ? 636 : 389),
            tls: $tls,
        );
    }

    /**
     * URI for the given host, e.g. ldaps://ldap.example.com:636.
     */
    public function uri(string $host): string
    {
        if (str_contains($host, '://')) {
            return $host;
        }

        return ($this->tls === TlsMode::Ldaps ? 'ldaps' : 'ldap') . '://' . $host . ':' . $this->port;
    }
}
