<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

final readonly class LdapAttributeType
{
    public const SYNTAX_BOOLEAN = '1.3.6.1.4.1.1466.115.121.1.7';
    public const SYNTAX_DIRECTORY_STRING = '1.3.6.1.4.1.1466.115.121.1.15';
    public const SYNTAX_DISTINGUISHED_NAME = '1.3.6.1.4.1.1466.115.121.1.12';
    public const SYNTAX_INTEGER = '1.3.6.1.4.1.1466.115.121.1.27';
    public const SYNTAX_JPEG = '1.3.6.1.4.1.1466.115.121.1.28';
    public const SYNTAX_NUMERIC_STRING = '1.3.6.1.4.1.1466.115.121.1.36';
    public const SYNTAX_OID = '1.3.6.1.4.1.1466.115.121.1.38';
    public const SYNTAX_OCTET_STRING = '1.3.6.1.4.1.1466.115.121.1.40';

    /**
     * @param list<string> $names
     * @param string|null $syntax Syntax OID without length suffix.
     */
    public function __construct(
        public string $oid,
        public array $names = [],
        public ?string $description = null,
        public ?string $superior = null,
        public ?string $equality = null,
        public ?string $ordering = null,
        public ?string $substring = null,
        public ?string $syntax = null,
        public ?int $maxLength = null,
        public bool $singleValue = false,
        public bool $collective = false,
        public bool $noUserModification = false,
        public bool $obsolete = false,
        public string $usage = 'userApplications',
    ) {}

    /**
     * @param array{oid: string, flags: list<string>, values: array<string, list<string>>} $parsed
     */
    public static function fromParsed(array $parsed): self
    {
        $v = $parsed['values'];
        $flags = $parsed['flags'];
        $syntax = $v['syntax'][0] ?? null;
        $maxLength = null;
        if ($syntax !== null && preg_match('/^(.*)\{(\d+)\}$/', $syntax, $m)) {
            $syntax = $m[1];
            $maxLength = (int) $m[2];
        }

        return new self(
            oid: $parsed['oid'],
            names: $v['name'] ?? [],
            description: $v['desc'][0] ?? null,
            superior: $v['sup'][0] ?? null,
            equality: $v['equality'][0] ?? null,
            ordering: $v['ordering'][0] ?? null,
            substring: $v['substr'][0] ?? null,
            syntax: $syntax,
            maxLength: $maxLength,
            singleValue: in_array('single-value', $flags, true),
            collective: in_array('collective', $flags, true),
            noUserModification: in_array('no-user-modification', $flags, true),
            obsolete: in_array('obsolete', $flags, true),
            usage: $v['usage'][0] ?? 'userApplications',
        );
    }

    public function name(): string
    {
        return $this->names[0] ?? $this->oid;
    }

    public function isUserApplication(): bool
    {
        return strcasecmp($this->usage, 'userApplications') === 0;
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
