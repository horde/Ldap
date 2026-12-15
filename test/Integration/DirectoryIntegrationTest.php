<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Integration;

use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapPartialOperationException;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdifReader;
use Horde\Ldap\LdifWriter;
use Horde\Ldap\NonAtomicMovePolicy;
use PHPUnit\Framework\Attributes\CoversNothing;

#[CoversNothing]
class DirectoryIntegrationTest extends IntegrationTestCase
{
    private function unit(string $name): \Horde\Ldap\LdapDn
    {
        $dn = $this->dn('ou=' . $name);
        $this->client->add(new LdapEntry($dn, ['objectClass' => ['organizationalUnit'], 'ou' => [$name]]), $this->admin);

        return $dn;
    }

    /**
     * Lower-cased DNs below $base (excluding it), sorted.
     *
     * @return list<string>
     */
    private function tree(\Horde\Ldap\LdapDn $base): array
    {
        $dns = [];
        foreach ($this->client->entries(LdapQuery::in($base)->select('1.1'), $this->admin) as $entry) {
            $dns[] = strtolower((string) $entry->dn());
        }
        sort($dns);

        return $dns;
    }

    public function testCopyLeafRewritesTheRdnAttribute(): void
    {
        $this->client->add($this->person('src'), $this->admin);
        $copy = $this->client->copy($this->dn('uid=src'), $this->dn('uid=dst'), $this->admin);

        $this->assertSame((string) $this->dn('uid=dst'), (string) $copy);
        $entry = $this->client->find($this->dn('uid=dst'), $this->admin);
        $this->assertSame(['dst'], $entry?->values('uid'));
        $this->assertSame(['Person src'], $entry?->values('cn'));
        $this->assertTrue($this->client->exists($this->dn('uid=src'), $this->admin), 'Source must remain');
    }

    public function testRecursiveCopyDuplicatesTheSubtree(): void
    {
        $src = $this->unit('src');
        $this->client->add($this->person('a', parent: $src), $this->admin);
        $sub = $src->child('ou=sub');
        $this->client->add(new LdapEntry($sub, ['objectClass' => ['organizationalUnit'], 'ou' => ['sub']]), $this->admin);
        $this->client->add($this->person('b', parent: $sub), $this->admin);

        $dst = $this->dn('ou=dst');
        $this->client->copy($src, $dst, $this->admin, recursive: true);

        $names = static fn(array $dns, string $unit): array => array_map(
            static fn(string $dn): string => str_replace($unit, 'X', $dn),
            $dns,
        );
        $this->assertSame(
            $names($this->tree($src), strtolower((string) $src)),
            $names($this->tree($dst), strtolower((string) $dst)),
        );
        $this->assertCount(4, $this->tree($dst));
    }

    public function testMoveLeaf(): void
    {
        $this->client->add($this->person('mv'), $this->admin);
        $target = $this->unit('target');

        $new = $this->client->move($this->dn('uid=mv'), $target, $this->admin);

        $this->assertSame((string) $target->child('uid=mv'), (string) $new);
        $this->assertTrue($this->client->exists($new, $this->admin));
        $this->assertFalse($this->client->exists($this->dn('uid=mv'), $this->admin));
    }

    public function testRecursiveMoveWithEmulationFallbackPolicy(): void
    {
        $src = $this->unit('src');
        $this->client->add($this->person('a', parent: $src), $this->admin);
        $this->client->add($this->person('b', parent: $src), $this->admin);
        $target = $this->unit('target');
        $before = array_map(
            static fn(string $dn): string => str_replace(strtolower((string) $src), 'X', $dn),
            $this->tree($src),
        );

        // Works whether the server renames non-leaf entries natively or
        // refuses and the client emulates the move.
        $new = $this->client->move(
            $src,
            $target,
            $this->admin,
            recursive: true,
            policy: NonAtomicMovePolicy::ClientSideCopyDelete,
        );

        $this->assertFalse($this->client->exists($src, $this->admin));
        $after = array_map(
            static fn(string $dn): string => str_replace(strtolower((string) $new), 'X', $dn),
            $this->tree($new),
        );
        $this->assertSame($before, $after);
    }

    public function testImportAppliesLdifRecords(): void
    {
        $ldif = <<<LDIF
            version: 1

            dn: {$this->dn('uid=imp1')}
            objectClass: top
            objectClass: person
            objectClass: organizationalPerson
            objectClass: inetOrgPerson
            uid: imp1
            cn: Import One
            sn: One

            dn: {$this->dn('uid=imp2')}
            objectClass: top
            objectClass: person
            objectClass: organizationalPerson
            objectClass: inetOrgPerson
            uid: imp2
            cn: Import Two
            sn: Two

            dn: {$this->dn('uid=imp1')}
            changetype: modify
            replace: sn
            sn: Uno
            -

            dn: {$this->dn('uid=imp2')}
            changetype: delete

            LDIF;

        $this->assertSame(4, $this->client->import(LdifReader::fromString($ldif), $this->admin));
        $this->assertSame(['Uno'], $this->client->find($this->dn('uid=imp1'), $this->admin)?->values('sn'));
        $this->assertFalse($this->client->exists($this->dn('uid=imp2'), $this->admin));
    }

    public function testExportAndReimportRoundTrip(): void
    {
        $this->client->add($this->person('rt1', ['givenName' => ['Jürgen'], 'description' => [' leading space', 'a:colon']]), $this->admin);
        $this->client->add($this->person('rt2'), $this->admin);
        $query = LdapQuery::in($this->scratch, LdapFilter::objectClass('inetOrgPerson'));

        $entries = iterator_to_array($this->client->entries($query, $this->admin), false);
        $ldif = (new LdifWriter())->write($entries);

        $this->client->delete(new \Horde\Ldap\LdapDeleteRequest($this->dn('uid=rt1')), $this->admin);
        $this->client->delete(new \Horde\Ldap\LdapDeleteRequest($this->dn('uid=rt2')), $this->admin);
        $this->assertSame(2, $this->client->import(LdifReader::fromString($ldif), $this->admin));

        $restored = $this->client->find($this->dn('uid=rt1'), $this->admin);
        $this->assertSame(['Jürgen'], $restored?->values('givenName'));
        $this->assertEqualsCanonicalizing([' leading space', 'a:colon'], $restored?->values('description') ?? []);
        $this->assertTrue($this->client->exists($this->dn('uid=rt2'), $this->admin));
    }

    public function testImportStopsAtTheFirstFailureAndReportsProgress(): void
    {
        $this->client->add($this->person('exists'), $this->admin);
        $records = [
            $this->person('new1'),
            $this->person('exists'),
            $this->person('new2'),
        ];

        try {
            $this->client->import($records, $this->admin);
            $this->fail('Importing an existing entry must fail');
        } catch (LdapPartialOperationException $e) {
            $this->assertSame([(string) $this->dn('uid=new1')], array_map('strval', $e->completed()));
        }
        $this->assertTrue($this->client->exists($this->dn('uid=new1'), $this->admin));
        $this->assertFalse($this->client->exists($this->dn('uid=new2'), $this->admin));
    }
}
