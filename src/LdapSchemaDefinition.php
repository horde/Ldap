<?php

declare(strict_types=1);

namespace Horde\Ldap;

/**
 * Generic schema element matching rule or syntax.
 */
final readonly class LdapSchemaDefinition
{
    /**
     * @param list<string> $names
     */
    public function __construct(
        public string $oid,
        public array $names = [],
        public ?string $description = null,
    ) {}

    public function name(): string
    {
        return $this->names[0] ?? $this->oid;
    }
}
