<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * Rename and/or move an entry (RFC 4511 ModifyDN).
 */
final readonly class LdapModifyDNRequest
{
    public LdapDn $oldDn;
    public LdapDn $newDn;

    /** New leftmost RDN. */
    public string $newRdn;

    /** New parent or null if the parent does not change. */
    public ?LdapDn $newParent;

    public function __construct(
        LdapDn|LdapEntry|string $old,
        LdapDn|LdapEntry|string $new,
        public bool $deleteOldRdn = true,
    ) {
        $this->oldDn = self::dn($old);
        $this->newDn = self::dn($new);
        if ($this->oldDn->isEmpty() || $this->newDn->isEmpty()) {
            throw new InvalidArgumentException('ModifyDN requires non-empty DNs');
        }
        $this->newRdn = $this->newDn->rdn();
        $parent = $this->newDn->parent();
        $this->newParent = $parent->equals($this->oldDn->parent()) ? null : $parent;
    }

    private static function dn(LdapDn|LdapEntry|string $value): LdapDn
    {
        return match (true) {
            $value instanceof LdapEntry => $value->dn(),
            $value instanceof LdapDn => $value,
            default => LdapDn::fromString($value),
        };
    }
}
