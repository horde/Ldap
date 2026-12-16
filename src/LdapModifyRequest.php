<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Immutable list of changes to apply to one entry.
 */
final readonly class LdapModifyRequest
{
    /**
     * @param list<LdapModification> $modifications
     */
    public function __construct(
        public LdapDn $dn,
        public array $modifications = [],
    ) {}

    public static function for(LdapDn|LdapEntry|string $target): self
    {
        return new self(match (true) {
            $target instanceof LdapEntry => $target->dn(),
            $target instanceof LdapDn => $target,
            default => LdapDn::fromString($target),
        });
    }

    /**
     * Computes the changes that turn $current into $desired.
     *
     * Values are compared case-insensitively by default.
     * $caseSensitive = true for a byte exact comparison, e.g. for attributes
     * whose equality is case-sensitive such as octet strings or some DN/IA5 syntaxes.
     *
     * @param bool $deleteMissing Remove attributes absent from $desired.
     * @param bool $caseSensitive Compare values byte-exactly instead of
     *     case insensitively.
     */
    public static function fromDiff(
        LdapEntry $current,
        LdapEntryModel $desired,
        bool $deleteMissing = false,
        bool $caseSensitive = false,
    ): self {
        $request = self::for($current);
        $seen = [];
        foreach ($desired->attributes() as $name => $values) {
            $name = (string) $name;
            $seen[strtolower($name)] = true;
            $new = array_values((array) $values);
            $old = $current->values($name);
            if ($new === []) {
                if ($old !== []) {
                    $request = $request->delete($name);
                }
                continue;
            }
            if (self::sameValues($old, $new, $caseSensitive)) {
                continue;
            }
            $request = $request->replace($name, ...$new);
        }
        if ($deleteMissing) {
            foreach (array_keys($current->attributes()) as $name) {
                if (!isset($seen[strtolower($name)]) && strtolower($name) !== 'objectclass') {
                    $request = $request->delete($name);
                }
            }
        }

        return $request;
    }

    public function add(string $attribute, string ...$values): self
    {
        return $this->append(new LdapModification(ModifyOperation::Add, $attribute, array_values($values)));
    }

    public function replace(string $attribute, string ...$values): self
    {
        return $this->append(new LdapModification(ModifyOperation::Replace, $attribute, array_values($values)));
    }

    /**
     * Deletes the given values or the whole attribute when none are given.
     */
    public function delete(string $attribute, string ...$values): self
    {
        return $this->append(new LdapModification(ModifyOperation::Delete, $attribute, array_values($values)));
    }

    public function isEmpty(): bool
    {
        return $this->modifications === [];
    }

    private function append(LdapModification $modification): self
    {
        return new self($this->dn, [...$this->modifications, $modification]);
    }

    /**
     * @param list<string> $a
     * @param list<string> $b
     */
    private static function sameValues(array $a, array $b, bool $caseSensitive): bool
    {
        if (count($a) !== count($b)) {
            return false;
        }
        if (!$caseSensitive) {
            $a = array_map('strtolower', $a);
            $b = array_map('strtolower', $b);
        }
        sort($a);
        sort($b);

        return $a === $b;
    }
}
