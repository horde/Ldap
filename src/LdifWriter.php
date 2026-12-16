<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * LDIF serializer (RFC 2849). Values that are not SAFE-STRINGs are
 * base64-encoded and long lines are folded.
 */
final readonly class LdifWriter
{
    /**
     * @param int $lineLength Maximum line length in bytes; 0 disables folding.
     * @param bool $version Emit "version: 1" before the first record.
     */
    public function __construct(
        public int $lineLength = 76,
        public bool $version = true,
    ) {
        if ($lineLength < 0 || $lineLength === 1) {
            throw new InvalidArgumentException('Line length must be 0 or at least 2');
        }
    }

    /**
     * @param iterable<LdapEntryModel|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest> $records
     */
    public function write(iterable $records): string
    {
        $out = $this->version ? "version: 1\n" : '';
        $first = !$this->version;
        foreach ($records as $record) {
            $out .= ($first ? '' : "\n") . $this->record($record);
            $first = false;
        }

        return $out;
    }

    /**
     * @param resource $stream
     * @param iterable<LdapEntryModel|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest> $records
     */
    public function writeTo($stream, iterable $records): void
    {
        $first = true;
        foreach ($records as $record) {
            $prefix = $first && $this->version ? "version: 1\n\n" : ($first ? '' : "\n");
            fwrite($stream, $prefix . $this->record($record));
            $first = false;
        }
    }

    /**
     * Serializes one record without separators or version line.
     */
    public function record(LdapEntryModel|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest $record): string
    {
        return match (true) {
            $record instanceof LdapEntryModel => $this->entryBlock($record->dn(), $record->attributes()),
            $record instanceof LdapAddRequest => $this->entryBlock($record->dn, $record->attributes, 'add'),
            $record instanceof LdapModifyRequest => $this->modifyBlock($record),
            $record instanceof LdapDeleteRequest => $this->line('dn', (string) $record->dn) . $this->line('changetype', 'delete'),
            $record instanceof LdapModifyDNRequest => $this->moddnBlock($record),
        };
    }

    /**
     * @param array<string, list<string>|string> $attributes
     */
    private function entryBlock(LdapDn $dn, array $attributes, ?string $changeType = null): string
    {
        $out = $this->line('dn', (string) $dn);
        if ($changeType !== null) {
            $out .= $this->line('changetype', $changeType);
        }
        foreach ($attributes as $name => $values) {
            foreach ((array) $values as $value) {
                $out .= $this->line((string) $name, (string) $value);
            }
        }

        return $out;
    }

    private function modifyBlock(LdapModifyRequest $request): string
    {
        $out = $this->line('dn', (string) $request->dn) . $this->line('changetype', 'modify');
        foreach ($request->modifications as $modification) {
            $out .= $this->line($modification->operation->value, $modification->attribute);
            foreach ($modification->values as $value) {
                $out .= $this->line($modification->attribute, $value);
            }
            $out .= "-\n";
        }

        return $out;
    }

    private function moddnBlock(LdapModifyDNRequest $request): string
    {
        $out = $this->line('dn', (string) $request->oldDn)
            . $this->line('changetype', 'moddn')
            . $this->line('newrdn', $request->newRdn)
            . $this->line('deleteoldrdn', $request->deleteOldRdn ? '1' : '0');
        if ($request->newParent !== null) {
            $out .= $this->line('newsuperior', (string) $request->newParent);
        }

        return $out;
    }

    private function line(string $name, string $value): string
    {
        $line = self::isSafe($value) ? "$name: $value" : "$name:: " . base64_encode($value);
        if ($this->lineLength === 0 || strlen($line) <= $this->lineLength) {
            return $line . "\n";
        }
        $out = substr($line, 0, $this->lineLength) . "\n";
        $rest = substr($line, $this->lineLength);
        $chunk = $this->lineLength - 1;
        while ($rest !== '') {
            $out .= ' ' . substr($rest, 0, $chunk) . "\n";
            $rest = substr($rest, $chunk);
        }

        return $out;
    }

    private static function isSafe(string $value): bool
    {
        if ($value === '') {
            return true;
        }
        if (in_array($value[0], [' ', ':', '<'], true) || str_ends_with($value, ' ')) {
            return false;
        }

        return preg_match('/^[\x01-\x09\x0B\x0C\x0E-\x7F]*$/', $value) === 1;
    }
}
