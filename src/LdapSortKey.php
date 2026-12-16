<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * One server side sort key (RFC 2891 SortKeyList item).
 */
final readonly class LdapSortKey
{
    public function __construct(
        public string $attribute,
        public bool $descending = false,
        public ?string $matchingRule = null,
    ) {
        if (!preg_match('/^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$|^\d+(\.\d+)*$/', $attribute)) {
            throw new InvalidArgumentException('Invalid sort attribute "' . $attribute . '"');
        }
    }

    public static function asc(string $attribute, ?string $matchingRule = null): self
    {
        return new self($attribute, false, $matchingRule);
    }

    public static function desc(string $attribute, ?string $matchingRule = null): self
    {
        return new self($attribute, true, $matchingRule);
    }

    /**
     * Parses "sn", "-sn" (descending) or "sn:caseIgnoreOrderingMatch".
     */
    public static function parse(string $spec): self
    {
        $descending = str_starts_with($spec, '-');
        $spec = ltrim($spec, '+-');
        [$attribute, $rule] = array_pad(explode(':', $spec, 2), 2, null);

        return new self($attribute, $descending, $rule === '' ? null : $rule);
    }

    /** RFC 2891 textual form, e.g. "-sn:caseIgnoreOrderingMatch". */
    public function __toString(): string
    {
        return ($this->descending ? '-' : '')
            . $this->attribute
            . ($this->matchingRule !== null ? ':' . $this->matchingRule : '');
    }
}
