<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * One attribute change inside a modify request.
 */
final readonly class LdapModification
{
    /**
     * @param list<string> $values
     */
    public function __construct(
        public ModifyOperation $operation,
        public string $attribute,
        public array $values = [],
    ) {}
}
