<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Lazily, bind aware connection.
 *
 * The transport is opened on first use.
 * Bind is separate and stateful.
 */
final class LdapConnection
{
    private ?LdapHandle $handle = null;
    private ?string $boundTo = null;
    private ?LdapBindContext $lastBind = null;
    private int $hostIndex = 0;

    public function __construct(
        private readonly LdapAdapter $adapter,
        private readonly LdapConnectionConfig $config,
    ) {}

    public function config(): LdapConnectionConfig
    {
        return $this->config;
    }

    public function isConnected(): bool
    {
        return $this->handle !== null;
    }

    /**
     * Identity of the connection's physical transport or null if not
     * connected.
     */
    public function id(): ?string
    {
        return $this->handle?->id();
    }

    /**
     * Introspection: Is the connection currently bound as this context?
     */
    public function isBoundTo(LdapBindContext $context): bool
    {
        return $this->handle !== null && $this->boundTo === $context->identity();
    }

    /** Host connected to or null if not connected. */
    public function host(): ?string
    {
        return $this->handle?->host();
    }

    /** Negotiated LDAP protocol version or null if not connected.
     *
     * In practice this is always LDAPv3.
     */
    public function protocolVersion(): ?int
    {
        return $this->handle?->protocolVersion();
    }

    /** True if TLS (StartTLS or LDAPS) is active. False if not connected. */
    public function isTlsActive(): bool
    {
        return $this->handle?->isTlsActive() ?? false;
    }

    public function lastBind(): ?LdapBindContext
    {
        return $this->handle === null ? null : $this->lastBind;
    }

    public function handle(): LdapHandle
    {
        return $this->handle ??= $this->open();
    }

    /**
     * Binds unless already bound as the same identity.
     *
     * @throws LdapBindException
     */
    public function ensureBound(LdapBindContext $context): LdapHandle
    {
        $handle = $this->handle();
        $identity = $context->identity();
        if ($this->boundTo !== $identity) {
            $this->boundTo = null;
            $this->lastBind = null;
            $this->adapter->bind($handle, $context);
            $this->boundTo = $identity;
            $this->lastBind = $context;
        }

        return $handle;
    }

    public function disconnect(): void
    {
        if ($this->handle !== null) {
            try {
                $this->adapter->disconnect($this->handle);
            } finally {
                $this->forget();
            }
        }
    }

    /**
     * Runs an operation bound as $bind. Reconnects if the connection is lost.
     *
     * @template T
     * @param callable(LdapAdapter, LdapHandle): T $operation
     * @return T
     */
    public function execute(LdapBindContext $bind, callable $operation): mixed
    {
        $attempts = 0;
        while (true) {
            try {
                $handle = $this->ensureBound($bind);

                return $operation($this->adapter, $handle);
            } catch (LdapConnectionLostException $e) {
                $this->hostIndex = ($this->hostIndex + 1) % count($this->config->hosts);
                $this->forget();
                if (++$attempts > $this->config->maxRetries) {
                    throw $e;
                }
            }
        }
    }

    private function open(): LdapHandle
    {
        $errors = [];
        $hostCount = count($this->config->hosts);
        for ($offset = 0; $offset < $hostCount; $offset++) {
            $index = ($this->hostIndex + $offset) % $hostCount;
            $host = $this->config->hosts[$index];
            try {
                $this->hostIndex = $index;

                return $this->adapter->connect($this->config, $host);
            } catch (LdapConnectionException $e) {
                $errors[] = $host . ': ' . $e->getMessage();
            }
        }

        throw new LdapConnectionException('Could not connect to any LDAP host (' . implode('; ', $errors) . ')');
    }

    private function forget(): void
    {
        $this->handle = null;
        $this->boundTo = null;
        $this->lastBind = null;
    }
}
