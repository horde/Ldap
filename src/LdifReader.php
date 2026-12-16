<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Generator;
use InvalidArgumentException;

/**
 * Streaming LDIF parser (RFC 2849).
 *
 * Yields one object per record: An {@see LdapEntry} for content records or
 * {@see LdapAddRequest}, {@see LdapModifyRequest}, {@see LdapDeleteRequest} or
 * {@see LdapModifyDNRequest} for change records. Base64 values are decoded.
 *
 * URL values (`attr:< file://...`) and `control:` lines are rejected.
 */
final class LdifReader
{
    /**
     * @return Generator<int, LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest>
     * @throws LdifException
     */
    public static function fromString(string $ldif): Generator
    {
        $stream = fopen('php://memory', 'w+');
        if ($stream === false) {
            throw new LdifException('Could not open memory stream');
        }
        fwrite($stream, $ldif);
        rewind($stream);
        try {
            yield from self::fromStream($stream);
        } finally {
            fclose($stream);
        }
    }

    /**
     * @param resource $stream
     * @return Generator<int, LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest>
     * @throws LdifException
     */
    public static function fromStream($stream): Generator
    {
        $block = [];
        $first = true;
        foreach (self::logicalLines($stream) as [$number, $line]) {
            if ($line !== '') {
                if ($line[0] !== '#') {
                    $block[] = [$number, $line];
                }
                continue;
            }
            if ($block !== []) {
                $record = self::record($block, $first);
                $first = false;
                if ($record !== null) {
                    yield $record;
                }
                $block = [];
            }
        }
        if ($block !== []) {
            $record = self::record($block, $first);
            if ($record !== null) {
                yield $record;
            }
        }
    }

    /**
     * Lines with folding undone.
     *
     * @param resource $stream
     * @return Generator<int, array{int, string}>
     */
    private static function logicalLines($stream): Generator
    {
        $pending = null;
        $pendingNumber = 0;
        $number = 0;
        while (($raw = fgets($stream)) !== false) {
            $number++;
            $line = rtrim($raw, "\r\n");
            if ($number === 1 && str_starts_with($line, "\xEF\xBB\xBF")) {
                $line = substr($line, 3);
            }
            if ($pending !== null && $line !== '' && $line[0] === ' ') {
                $pending .= substr($line, 1);
                continue;
            }
            if ($pending !== null) {
                yield [$pendingNumber, $pending];
            }
            $pending = $line;
            $pendingNumber = $number;
        }
        if ($pending !== null) {
            yield [$pendingNumber, $pending];
        }
    }

    /**
     * @param list<array{int, string}> $block
     */
    private static function record(array $block, bool $mayHaveVersion): LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest|null
    {
        $lines = [];
        foreach ($block as [$number, $line]) {
            $lines[] = self::split($number, $line);
        }
        if ($mayHaveVersion && strtolower($lines[0][0]) === 'version') {
            if ($lines[0][1] !== '1') {
                throw new LdifException("Unsupported LDIF version '{$lines[0][1]}' on line {$lines[0][2]}");
            }
            array_shift($lines);
            if ($lines === []) {
                return null;
            }
        }
        [$name, $value, $number] = $lines[0];
        if (strtolower($name) !== 'dn') {
            throw new LdifException("Record must start with dn on line $number");
        }
        try {
            $dn = LdapDn::fromString($value);
        } catch (InvalidLdapDnException $e) {
            throw new LdifException("Invalid dn on line $number: " . $e->getMessage(), 0, $e);
        }
        array_shift($lines);
        if ($lines === []) {
            throw new LdifException("Record for $dn has no content (line $number)");
        }
        if (strtolower($lines[0][0]) === 'control') {
            throw new LdifException("Control is not supported (line {$lines[0][2]})");
        }
        if (strtolower($lines[0][0]) !== 'changetype') {
            return new LdapEntry($dn, self::attributes($lines));
        }
        [, $type, $typeLine] = array_shift($lines);

        return match (strtolower($type)) {
            'add' => self::add($dn, $lines, $typeLine),
            'delete' => $lines === []
                ? new LdapDeleteRequest($dn)
                : throw new LdifException("Unexpected content after changetype delete (line {$lines[0][2]})"),
            'modify' => self::modify($dn, $lines),
            'moddn', 'modrdn' => self::moddn($dn, $lines, $typeLine),
            default => throw new LdifException("Unknown changetype '$type' on line $typeLine"),
        };
    }

    /**
     * @param list<array{string, string, int}> $lines
     */
    private static function add(LdapDn $dn, array $lines, int $line): LdapAddRequest
    {
        if ($lines === []) {
            throw new LdifException("Change type add without attributes (line $line)");
        }

        return new LdapAddRequest(new LdapEntry($dn, self::attributes($lines)));
    }

    /**
     * @param list<array{string, string, int}> $lines
     * @return array<string, list<string>>
     */
    private static function attributes(array $lines): array
    {
        $attributes = [];
        $names = [];
        foreach ($lines as [$name, $value, $number]) {
            if ($name === '-') {
                throw new LdifException("Unexpected '-' on line $number");
            }
            $key = strtolower($name);
            $name = $names[$key] ??= $name;
            $attributes[$name][] = $value;
        }

        return $attributes;
    }

    /**
     * @param list<array{string, string, int}> $lines
     */
    private static function modify(LdapDn $dn, array $lines): LdapModifyRequest
    {
        $request = LdapModifyRequest::for($dn);
        $count = count($lines);
        for ($i = 0; $i < $count;) {
            [$operation, $attribute, $number] = $lines[$i++];
            $values = [];
            while ($i < $count && $lines[$i][0] !== '-') {
                [$name, $value, $valueNumber] = $lines[$i++];
                if (strcasecmp($name, $attribute) !== 0) {
                    throw new LdifException("Expected value of '$attribute' but found '$name' on line $valueNumber");
                }
                $values[] = $value;
            }
            if ($i < $count) {
                $i++;
            }
            $request = match (strtolower($operation)) {
                'add' => $request->add($attribute, ...$values),
                'delete' => $request->delete($attribute, ...$values),
                'replace' => $request->replace($attribute, ...$values),
                default => throw new LdifException("Unknown modify operation '$operation' on line $number"),
            };
        }

        return $request;
    }

    /**
     * @param list<array{string, string, int}> $lines
     */
    private static function moddn(LdapDn $dn, array $lines, int $line): LdapModifyDNRequest
    {
        $fields = [];
        foreach ($lines as [$name, $value]) {
            $fields[strtolower($name)] = $value;
        }
        if (!isset($fields['newrdn'])) {
            throw new LdifException("Moddn without newrdn (line $line)");
        }
        $deleteOld = ($fields['deleteoldrdn'] ?? '1') !== '0';
        $parent = array_key_exists('newsuperior', $fields) ? $fields['newsuperior'] : (string) $dn->parent();
        $newDn = $parent === '' ? $fields['newrdn'] : $fields['newrdn'] . ',' . $parent;
        try {
            return new LdapModifyDNRequest($dn, $newDn, $deleteOld);
        } catch (InvalidArgumentException $e) {
            throw new LdifException("Invalid moddn (line $line): " . $e->getMessage(), 0, $e);
        }
    }

    /**
     * @return array{string, string, int} name, decoded value, line number
     */
    private static function split(int $number, string $line): array
    {
        if ($line === '-') {
            return ['-', '', $number];
        }
        if (!preg_match('/^([A-Za-z0-9][A-Za-z0-9.;-]*)(::|:<|:) *(.*)$/s', $line, $m)) {
            throw new LdifException("Malformed line $number: $line");
        }
        [, $name, $separator, $value] = $m;
        if ($separator === ':<') {
            throw new LdifException("URL values are not supported (line $number)");
        }
        if ($separator === '::') {
            $decoded = base64_decode($value, true);
            if ($decoded === false) {
                throw new LdifException("Invalid base64 on line $number");
            }
            $value = $decoded;
        }

        return [$name, $value, $number];
    }
}
