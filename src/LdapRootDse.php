<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Jan Wagner
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Immutable view of the server's root DSE (RFC 4512 section 5.1).
 * Indicates features the server supports.
 * Obtain it with {@see LdapClient::rootDse()}.
 */
final readonly class LdapRootDse
{
    public const OID_PAGED_RESULTS = '1.2.840.113556.1.4.319';
    public const OID_SORT_REQUEST = '1.2.840.113556.1.4.473';
    public const OID_MANAGE_DSA_IT = '2.16.840.1.113730.3.4.2';
    public const OID_START_TLS = '1.3.6.1.4.1.1466.20037';
    public const OID_PASSWORD_MODIFY = '1.3.6.1.4.1.4203.1.11.1';

    public function __construct(public LdapEntry $entry) {}

    /**
     * @return list<string>
     */
    public function values(string $attribute): array
    {
        return $this->entry->values($attribute);
    }

    /**
     * @return list<string>
     */
    public function namingContexts(): array
    {
        return $this->values('namingContexts');
    }

    /**
     * @return list<LdapDn>
     */
    public function namingContextDns(): array
    {
        return array_map(LdapDn::fromString(...), $this->namingContexts());
    }

    public function subschemaSubentry(): ?LdapDn
    {
        $dn = $this->entry->first('subschemaSubentry');

        return $dn === null ? null : LdapDn::fromString($dn);
    }

    public function vendorName(): ?string
    {
        return $this->entry->first('vendorName');
    }

    public function vendorVersion(): ?string
    {
        return $this->entry->first('vendorVersion');
    }

    public function supportsControl(string $oid): bool
    {
        return in_array($oid, $this->values('supportedControl'), true);
    }

    public function supportsExtension(string $oid): bool
    {
        return in_array($oid, $this->values('supportedExtension'), true);
    }

    public function supportsFeature(string $oid): bool
    {
        return in_array($oid, $this->values('supportedFeatures'), true);
    }

    public function supportsSaslMechanism(string $mechanism): bool
    {
        return $this->entry->hasValue('supportedSASLMechanisms', $mechanism);
    }

    public function supportsVersion(int $version): bool
    {
        return in_array((string) $version, $this->values('supportedLDAPVersion'), true);
    }

    public function supportsSorting(): bool
    {
        return $this->supportsControl(self::OID_SORT_REQUEST);
    }

    public function supportsPaging(): bool
    {
        return $this->supportsControl(self::OID_PAGED_RESULTS);
    }
}
