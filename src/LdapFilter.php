<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;
use Stringable;

/**
 * Immutable search filter (RFC 4515) with value escaping built in.
 *
 * Use the named constructors. User supplied values are always escaped. Raw
 * filter strings are only accepted through {@see raw()}.
 */
final readonly class LdapFilter implements Stringable
{
    private function __construct(private string $expression) {}

    public static function equals(string $attribute, string $value): self
    {
        return self::leaf($attribute, '=', $value);
    }

    public static function present(string $attribute): self
    {
        return new self('(' . self::attribute($attribute) . '=*)');
    }

    public static function startsWith(string $attribute, string $value): self
    {
        return new self('(' . self::attribute($attribute) . '=' . self::escapeValue($value) . '*)');
    }

    public static function endsWith(string $attribute, string $value): self
    {
        return new self('(' . self::attribute($attribute) . '=*' . self::escapeValue($value) . ')');
    }

    public static function contains(string $attribute, string $value): self
    {
        return new self('(' . self::attribute($attribute) . '=*' . self::escapeValue($value) . '*)');
    }

    public static function greaterOrEqual(string $attribute, string $value): self
    {
        return self::leaf($attribute, '>=', $value);
    }

    public static function lessOrEqual(string $attribute, string $value): self
    {
        return self::leaf($attribute, '<=', $value);
    }

    public static function approx(string $attribute, string $value): self
    {
        return self::leaf($attribute, '~=', $value);
    }

    public static function objectClass(string $class): self
    {
        return self::equals('objectClass', $class);
    }

    public static function allOf(self ...$filters): self
    {
        return self::combine('&', $filters);
    }

    public static function anyOf(self ...$filters): self
    {
        return self::combine('|', $filters);
    }

    public static function not(self $filter): self
    {
        return new self('(!' . $filter . ')');
    }

    /**
     * Matches every entry that has an objectClass.
     */
    public static function any(): self
    {
        return self::present('objectClass');
    }

    /**
     * Wraps a trusted, pre-escaped filter string.
     *
     * @throws InvalidArgumentException if the parentheses are unbalanced.
     */
    public static function raw(string $filter): self
    {
        $depth = 0;
        $length = strlen($filter);
        for ($i = 0; $i < $length; $i++) {
            if ($filter[$i] === '\\') {
                $i++;
                continue;
            }
            $depth += match ($filter[$i]) {
                '(' => 1,
                ')' => -1,
                default => 0,
            };
            if ($depth < 0 || ($depth === 0 && $i < $length - 1)) {
                throw new InvalidArgumentException('Malformed LDAP filter: ' . $filter);
            }
        }
        if ($length === 0 || $depth !== 0) {
            throw new InvalidArgumentException('Malformed LDAP filter: ' . $filter);
        }

        return new self($filter);
    }

    /**
     * Escapes a value for use in a filter assertion (RFC 4515 section 3).
     */
    public static function escapeValue(string $value): string
    {
        return strtr($value, [
            '\\' => '\5c',
            '*' => '\2a',
            '(' => '\28',
            ')' => '\29',
            "\0" => '\00',
        ]);
    }

    public function __toString(): string
    {
        return $this->expression;
    }

    private static function leaf(string $attribute, string $operator, string $value): self
    {
        return new self('(' . self::attribute($attribute) . $operator . self::escapeValue($value) . ')');
    }

    /**
     * @param list<self> $filters
     */
    private static function combine(string $operator, array $filters): self
    {
        if ($filters === []) {
            throw new InvalidArgumentException('A combined filter needs at least one operand');
        }

        return new self('(' . $operator . implode('', $filters) . ')');
    }

    private static function attribute(string $attribute): string
    {
        if (!preg_match('/^([A-Za-z][A-Za-z0-9-]*|\d+(\.\d+)*)(;[A-Za-z0-9-]+)*$/', $attribute)) {
            throw new InvalidArgumentException('Invalid attribute description: ' . $attribute);
        }

        return $attribute;
    }
}
