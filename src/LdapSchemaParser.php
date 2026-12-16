<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Jan Wagner, Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Parser for RFC 4512 schema description strings.
 *
 * - attributeTypes
 * - objectClasses
 * - matchingRules
 * - ldapSyntaxes
 *
 * @internal
 */
final class LdapSchemaParser
{
    private const FLAGS = [
        'obsolete', 'single-value', 'collective', 'no-user-modification',
        'abstract', 'structural', 'auxiliary',
    ];

    /**
     * @return array{oid: string, flags: list<string>, values: array<string, list<string>>}
     * @throws InvalidLdapSchemaException
     */
    public static function parse(string $definition): array
    {
        $tokens = self::tokenize($definition);
        if (count($tokens) < 3 || $tokens[0] !== '(' || end($tokens) !== ')') {
            throw new InvalidLdapSchemaException('Malformed schema definition: ' . $definition);
        }
        array_shift($tokens);
        array_pop($tokens);
        $oid = (string) array_shift($tokens);
        $flags = [];
        $values = [];
        while ($tokens !== []) {
            $keyword = strtolower((string) array_shift($tokens));
            if (in_array($keyword, self::FLAGS, true)) {
                $flags[] = $keyword;
                continue;
            }
            if ($tokens === []) {
                throw new InvalidLdapSchemaException('Missing value for ' . $keyword . ' in: ' . $definition);
            }
            $values[$keyword] = self::value($tokens, $definition);
        }

        return ['oid' => $oid, 'flags' => $flags, 'values' => $values];
    }

    /**
     * @param list<string> $tokens
     * @return list<string>
     */
    private static function value(array &$tokens, string $definition): array
    {
        $token = array_shift($tokens);
        if ($token !== '(') {
            return [(string) $token];
        }
        $list = [];
        while (true) {
            $token = array_shift($tokens);
            if ($token === null) {
                throw new InvalidLdapSchemaException('Unterminated list in: ' . $definition);
            }
            if ($token === ')') {
                return $list;
            }
            if ($token !== '$') {
                $list[] = $token;
            }
        }
    }

    /**
     * @return list<string>
     */
    private static function tokenize(string $definition): array
    {
        $tokens = [];
        $length = strlen($definition);
        for ($i = 0; $i < $length;) {
            $char = $definition[$i];
            if (ctype_space($char)) {
                $i++;
            } elseif ($char === '(' || $char === ')' || $char === '$') {
                $tokens[] = $char;
                $i++;
            } elseif ($char === "'") {
                $end = strpos($definition, "'", $i + 1);
                if ($end === false) {
                    throw new InvalidLdapSchemaException('Unterminated quote in: ' . $definition);
                }
                $tokens[] = str_ireplace(['\27', '\5c'], ["'", '\\'], substr($definition, $i + 1, $end - $i - 1));
                $i = $end + 1;
            } else {
                $start = $i;
                while ($i < $length && !ctype_space($definition[$i]) && !in_array($definition[$i], ['(', ')', '$', "'"], true)) {
                    $i++;
                }
                $tokens[] = substr($definition, $start, $i - $start);
            }
        }

        return $tokens;
    }
}
