<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

final readonly class LdapDeleteRequest
{
    public LdapDn $dn;

    /**
     * @param bool $recursive Also delete all descendants.
     */
    public function __construct(
        LdapDn|LdapEntry|string $target,
        public bool $recursive = false,
    ) {
        $this->dn = match (true) {
            $target instanceof LdapEntry => $target->dn(),
            $target instanceof LdapDn => $target,
            default => LdapDn::fromString($target),
        };
    }
}
