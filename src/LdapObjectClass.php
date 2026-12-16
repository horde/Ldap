<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

final readonly class LdapObjectClass
{
    /**
     * @param list<string> $names
     * @param list<string> $superiors
     * @param list<string> $must Attributes declared directly on this class.
     * @param list<string> $may
     */
    public function __construct(
        public string $oid,
        public array $names = [],
        public ?string $description = null,
        public array $superiors = [],
        public ObjectClassKind $kind = ObjectClassKind::Structural,
        public array $must = [],
        public array $may = [],
        public bool $obsolete = false,
    ) {}

    /**
     * @param array{oid: string, flags: list<string>, values: array<string, list<string>>} $parsed
     */
    public static function fromParsed(array $parsed): self
    {
        $v = $parsed['values'];
        $flags = $parsed['flags'];
        $kind = match (true) {
            in_array('abstract', $flags, true) => ObjectClassKind::Abstract,
            in_array('auxiliary', $flags, true) => ObjectClassKind::Auxiliary,
            default => ObjectClassKind::Structural,
        };

        return new self(
            oid: $parsed['oid'],
            names: $v['name'] ?? [],
            description: $v['desc'][0] ?? null,
            superiors: $v['sup'] ?? [],
            kind: $kind,
            must: $v['must'] ?? [],
            may: $v['may'] ?? [],
            obsolete: in_array('obsolete', $flags, true),
        );
    }

    public function name(): string
    {
        return $this->names[0] ?? $this->oid;
    }

    public function isNamed(string $nameOrOid): bool
    {
        if ($nameOrOid === $this->oid) {
            return true;
        }
        foreach ($this->names as $name) {
            if (strcasecmp($name, $nameOrOid) === 0) {
                return true;
            }
        }

        return false;
    }
}
