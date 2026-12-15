<?php

declare(strict_types=1);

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
