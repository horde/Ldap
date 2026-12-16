<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use SensitiveParameter;

/**
 * Simple bind. An empty DN and password is an anonymous bind.
 */
final readonly class LdapPasswordBind implements LdapBindContext
{
    use BindIdentityFingerprint;

    public function __construct(
        public LdapDn $dn,
        #[SensitiveParameter]
        private string $secret,
    ) {}

    public static function anonymous(): self
    {
        return new self(LdapDn::root(), '');
    }

    public static function forDn(string $dn, #[SensitiveParameter] string $secret): self
    {
        return new self(LdapDn::fromString($dn), $secret);
    }

    public function secret(): string
    {
        return $this->secret;
    }

    public function isAnonymous(): bool
    {
        return $this->dn->isEmpty() && $this->secret === '';
    }

    public function __toString(): string
    {
        return (string) $this->dn;
    }

    public function identity(): string
    {
        return (string) $this->dn . '#' . self::fingerprint($this->secret);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['dn' => (string) $this->dn, 'secret' => '***'];
    }
}
