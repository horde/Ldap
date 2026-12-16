<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use SensitiveParameter;

/**
 * SASL bind (e.g. GSSAPI, DIGEST-MD5, EXTERNAL).
 *
 * The identity is the bind DN if given else "sasl:<mechanism>:<authcId>"
 */
final readonly class LdapSaslBind implements LdapBindContext
{
    use BindIdentityFingerprint;

    public function __construct(
        public string $mechanism,
        public ?LdapDn $dn = null,
        #[SensitiveParameter]
        private ?string $password = null,
        public ?string $realm = null,
        public ?string $authcId = null,
        public ?string $authzId = null,
        public ?string $properties = null,
    ) {}

    public function password(): ?string
    {
        return $this->password;
    }

    public function __toString(): string
    {
        return $this->dn !== null && !$this->dn->isEmpty()
            ? (string) $this->dn
            : 'sasl:' . $this->mechanism . ':' . ($this->authcId ?? '');
    }

    public function identity(): string
    {
        return $this . '#' . self::fingerprint(
            $this->mechanism,
            $this->password,
            $this->realm,
            $this->authcId,
            $this->authzId,
            $this->properties,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['mechanism' => $this->mechanism, 'identity' => $this->identity(), 'password' => $this->password === null ? null : '***'];
    }
}
