<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Interface for a userspace schema
 *
 * Anything that can present itself as a DN plus attributes.
 *
 * Domain objects implement this to be persisted through add/modify requests
 * without the library knowing about their shape.
 */
interface LdapEntryModel
{
    public function dn(): LdapDn;

    /**
     * @return array<string, list<string>|string> attribute name => value(s)
     */
    public function attributes(): array;
}
