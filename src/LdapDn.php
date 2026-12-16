<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Stringable;

/**
 * Immutable distinguished name (RFC 4514).
 *
 * The original spelling is preserved for transmission. Equality normalizes and compares case insensitive.
 */
final readonly class LdapDn implements Stringable
{
    /** @var list<string> */
    private array $rdns;

    private function __construct(private string $dn)
    {
        $this->rdns = $dn === '' ? [] : self::splitUnescaped($dn, ',');
        foreach ($this->rdns as $rdn) {
            self::assertValidRdn($rdn, $dn);
        }
    }

    /**
     * @throws InvalidLdapDnException
     */
    public static function fromString(string $dn): self
    {
        return new self(trim($dn));
    }

    /**
     * The empty DN addressing the root DSE.
     */
    public static function root(): self
    {
        return new self('');
    }

    /**
     * Builds a DN from a single attribute/value RDN below a parent. The value
     * is escaped.
     */
    public static function fromRdn(string $attribute, string $value, self|string $parent = ''): self
    {
        $rdn = $attribute . '=' . self::escapeValue($value);
        $parent = (string) $parent;

        return new self($parent === '' ? $rdn : $rdn . ',' . $parent);
    }

    /**
     * Escapes an attribute value for use inside a DN (RFC 4514 s. 2.4).
     */
    public static function escapeValue(string $value): string
    {
        $escaped = '';
        for ($i = 0, $length = strlen($value); $i < $length; $i++) {
            $char = $value[$i];
            $ord = ord($char);
            if ($char === "\0" || $ord < 0x20 || $ord === 0x7f) {
                $escaped .= '\\' . strtoupper(sprintf('%02x', $ord));
            } elseif (str_contains('\\,+"<>;', $char)) {
                $escaped .= '\\' . $char;
            } else {
                $escaped .= $char;
            }
        }
        if ($value !== '' && ($value[0] === ' ' || $value[0] === '#')) {
            $escaped = '\\' . $escaped;
        }
        if (str_ends_with($value, ' ')) {
            $escaped = substr($escaped, 0, -1) . '\\ ';
        }

        return $escaped;
    }

    public function isEmpty(): bool
    {
        return $this->dn === '';
    }

    /**
     * Leftmost RDN, e.g. "cn=John" or "cn=John+uid=1".
     */
    public function rdn(): string
    {
        return $this->rdns[0] ?? '';
    }

    /**
     * Attribute/value pairs of the leftmost RDN, values unescaped.
     *
     * @return array<string, string>
     */
    public function rdnAttributes(): array
    {
        if ($this->rdn() === '') {
            return [];
        }
        $result = [];
        foreach (self::splitUnescaped($this->rdn(), '+') as $ava) {
            [$type, $value] = self::splitAva($ava);
            $result[trim($type)] = self::unescape($value);
        }

        return $result;
    }

    /**
     * @return list<string>
     */
    public function rdns(): array
    {
        return $this->rdns;
    }

    public function depth(): int
    {
        return count($this->rdns);
    }

    /**
     * The DN without its leftmost RDN. The parent of a single-RDN DN is the
     * empty DN.
     */
    public function parent(): self
    {
        return new self(implode(',', array_slice($this->rdns, 1)));
    }

    /**
     * Prepends an RDN (already escaped) to this DN.
     */
    public function child(string $rdn): self
    {
        return new self($this->dn === '' ? $rdn : $rdn . ',' . $this->dn);
    }

    public function withRdn(string $rdn): self
    {
        return $this->parent()->child($rdn);
    }

    public function equals(self|string $other): bool
    {
        $other = $other instanceof self ? $other : self::fromString($other);

        return $this->normalized() === $other->normalized();
    }

    public function isDescendantOf(self $ancestor): bool
    {
        $depth = $ancestor->depth();
        if ($depth >= $this->depth()) {
            return false;
        }
        $tail = array_slice($this->rdns, $this->depth() - $depth);

        return array_map(self::normalizeRdn(...), $tail) === array_map(self::normalizeRdn(...), $ancestor->rdns);
    }

    public function normalized(): string
    {
        return implode(',', array_map(self::normalizeRdn(...), $this->rdns));
    }

    public function __toString(): string
    {
        return $this->dn;
    }

    private static function normalizeRdn(string $rdn): string
    {
        $avas = [];
        foreach (self::splitUnescaped($rdn, '+') as $ava) {
            [$type, $value] = self::splitAva($ava);
            $avas[] = mb_strtolower(trim($type)) . '=' . mb_strtolower(trim(self::unescape($value)));
        }
        sort($avas);

        return implode('+', $avas);
    }

    private static function assertValidRdn(string $rdn, string $dn): void
    {
        foreach (self::splitUnescaped($rdn, '+') as $ava) {
            [$type, $value] = self::splitAva($ava);
            if ($type === '' || $value === '' && !str_contains($ava, '=')) {
                throw new InvalidLdapDnException(sprintf('Invalid DN "%s": malformed RDN "%s"', $dn, $rdn));
            }
            if (!preg_match('/^\s*([A-Za-z][A-Za-z0-9-]*|\d+(\.\d+)*)\s*$/', $type)) {
                throw new InvalidLdapDnException(sprintf('Invalid DN "%s": invalid attribute type "%s"', $dn, $type));
            }
        }
    }

    /**
     * @return array{0: string, 1: string}
     */
    private static function splitAva(string $ava): array
    {
        $parts = self::splitUnescaped($ava, '=', 2);

        return [$parts[0], $parts[1] ?? ''];
    }

    private static function unescape(string $value): string
    {
        return (string) preg_replace_callback(
            '/\\\\([0-9a-fA-F]{2}|.)/s',
            static fn(array $m): string => strlen($m[1]) === 2 && ctype_xdigit($m[1]) ? chr((int) hexdec($m[1])) : $m[1],
            $value,
        );
    }

    /**
     * @return list<string>
     */
    private static function splitUnescaped(string $value, string $separator, int $limit = PHP_INT_MAX): array
    {
        $parts = [];
        $current = '';
        $length = strlen($value);
        for ($i = 0; $i < $length; $i++) {
            $char = $value[$i];
            if ($char === '\\' && $i + 1 < $length) {
                $current .= $char . $value[++$i];
                continue;
            }
            if ($char === $separator && count($parts) < $limit - 1) {
                $parts[] = $current;
                $current = '';
                continue;
            }
            $current .= $char;
        }
        $parts[] = $current;

        return $parts;
    }
}
