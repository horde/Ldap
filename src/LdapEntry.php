<?php

declare(strict_types=1);

/**
 * Copyright 2003-2026 Tarjej Huse, Jan Wagner, Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Immutable entry as returned by a search. Detached from the connection.
 *
 * Attribute names are looked up case-insensitively.
 */
final readonly class LdapEntry implements LdapEntryModel
{
    /** @var array<string, list<string>> */
    private array $attributes;

    /** @var array<string, string> lowercase name => original name */
    private array $names;

    /**
     * @param array<string, list<string>|string> $attributes
     */
    public function __construct(
        private LdapDn $dn,
        array $attributes = [],
    ) {
        $normalized = [];
        $names = [];
        foreach ($attributes as $name => $values) {
            $name = (string) $name;
            $normalized[$name] = array_values((array) $values);
            $names[strtolower($name)] = $name;
        }
        $this->attributes = $normalized;
        $this->names = $names;
    }

    public function dn(): LdapDn
    {
        return $this->dn;
    }

    /**
     * @return array<string, list<string>>
     */
    public function attributes(): array
    {
        return $this->attributes;
    }

    public function has(string $attribute): bool
    {
        return isset($this->names[strtolower($attribute)]);
    }

    /**
     * @return list<string>
     */
    public function values(string $attribute): array
    {
        $name = $this->names[strtolower($attribute)] ?? null;

        return $name === null ? [] : $this->attributes[$name];
    }

    public function first(string $attribute, ?string $default = null): ?string
    {
        return $this->values($attribute)[0] ?? $default;
    }

    public function hasValue(string $attribute, string $value): bool
    {
        return in_array(strtolower($value), array_map('strtolower', $this->values($attribute)), true);
    }

    public function withAttribute(string $attribute, string ...$values): self
    {
        $attributes = $this->attributes;
        $existing = $this->names[strtolower($attribute)] ?? null;
        if ($existing !== null) {
            unset($attributes[$existing]);
        }
        $attributes[$attribute] = array_values($values);

        return new self($this->dn, $attributes);
    }

    public function withDn(LdapDn $dn): self
    {
        return new self($dn, $this->attributes);
    }
}
