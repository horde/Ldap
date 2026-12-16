<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Client-certificate authentication (SASL EXTERNAL over TLS).
 *
 * Declares the bind mechanism.
 * The certificate itself is configured on the connection
 * ({@see LdapConnectionConfig}).
 */
final readonly class LdapCertificateBind implements LdapBindContext
{
    use BindIdentityFingerprint;

    public function __construct(
        public ?LdapDn $dn = null,
        public ?string $authzId = null,
    ) {}

    public function __toString(): string
    {
        return $this->dn !== null && !$this->dn->isEmpty()
            ? (string) $this->dn
            : 'sasl:EXTERNAL:' . ($this->authzId ?? '');
    }

    public function identity(): string
    {
        return $this . '#' . self::fingerprint('EXTERNAL', $this->authzId);
    }
}
