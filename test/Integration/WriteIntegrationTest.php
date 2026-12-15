<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Integration;

use Horde\Ldap\LdapAddOrModify;
use Horde\Ldap\LdapAlreadyExistsException;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapNoSuchObjectException;
use Horde\Ldap\LdapStrictModeException;
use PHPUnit\Framework\Attributes\CoversNothing;

#[CoversNothing]
class WriteIntegrationTest extends IntegrationTestCase
{
    public function testAddAndReadBackIncludingNonAsciiAndBinaryValues(): void
    {
        $photo = "\xff\xd8\xff\xe0\x00\x10JFIF\x00";
        $entry = $this->person('rt', ['givenName' => ['Jürgen'], 'description' => ['one', 'two'], 'jpegPhoto' => [$photo]]);
        $this->client->add($entry, $this->admin);

        $found = $this->client->find($entry->dn(), $this->admin);
        $this->assertNotNull($found);
        $this->assertSame(['Jürgen'], $found->values('givenName'));
        $this->assertEqualsCanonicalizing(['one', 'two'], $found->values('description'));
        $this->assertSame([$photo], $found->values('jpegPhoto'));
    }

    public function testAddingAnExistingEntryFails(): void
    {
        $this->client->add($this->person('dup'), $this->admin);
        $this->expectException(LdapAlreadyExistsException::class);
        $this->client->add($this->person('dup'), $this->admin);
    }

    public function testStrictAddWithoutObjectClassIsRejectedLocally(): void
    {
        $this->expectException(LdapStrictModeException::class);
        $this->client->add(new LdapEntry($this->dn('uid=nooc'), ['uid' => ['nooc']]), $this->admin);
    }

    public function testModifyAddReplaceDelete(): void
    {
        $this->client->add($this->person('mod', ['description' => ['keep', 'drop']]), $this->admin);
        $dn = $this->dn('uid=mod');

        $this->client->modify(
            LdapModifyRequest::for($dn)
                ->replace('sn', 'Changed')
                ->add('telephoneNumber', '+49 1', '+49 2')
                ->delete('description', 'drop'),
            $this->admin,
        );

        $entry = $this->client->find($dn, $this->admin);
        $this->assertNotNull($entry);
        $this->assertSame(['Changed'], $entry->values('sn'));
        $this->assertEqualsCanonicalizing(['+49 1', '+49 2'], $entry->values('telephoneNumber'));
        $this->assertSame(['keep'], $entry->values('description'));

        $this->client->modify(LdapModifyRequest::for($dn)->delete('telephoneNumber'), $this->admin);
        $this->assertFalse($this->client->find($dn, $this->admin)?->has('telephoneNumber'));
    }

    public function testEmptyModifyDependsOnStrictness(): void
    {
        $this->client->add($this->person('empty'), $this->admin);
        $empty = LdapModifyRequest::for($this->dn('uid=empty'));
        $this->newClient(strict: false)->modify($empty, $this->admin);
        $this->expectException(LdapStrictModeException::class);
        $this->client->modify($empty, $this->admin);
    }

    public function testDelete(): void
    {
        $this->client->add($this->person('gone'), $this->admin);
        $this->client->delete(new LdapDeleteRequest($this->dn('uid=gone')), $this->admin);
        $this->assertFalse($this->client->exists($this->dn('uid=gone'), $this->admin));
    }

    public function testDeletingMissingEntryDependsOnStrictness(): void
    {
        $request = new LdapDeleteRequest($this->dn('uid=never'));
        $this->newClient(strict: false)->delete($request, $this->admin);
        $this->expectException(LdapNoSuchObjectException::class);
        $this->client->delete($request, $this->admin);
    }

    public function testRecursiveDeleteRemovesTheWholeSubtree(): void
    {
        $unit = $this->dn('ou=tree');
        $this->client->add(new LdapEntry($unit, ['objectClass' => ['organizationalUnit'], 'ou' => ['tree']]), $this->admin);
        $deep = $unit->child('ou=deep');
        $this->client->add(new LdapEntry($deep, ['objectClass' => ['organizationalUnit'], 'ou' => ['deep']]), $this->admin);
        $this->client->add($this->person('a', parent: $unit), $this->admin);
        $this->client->add($this->person('b', parent: $deep), $this->admin);

        $this->client->delete(new LdapDeleteRequest($unit, recursive: true), $this->admin);

        $this->assertFalse($this->client->exists($unit, $this->admin));
        $this->assertFalse($this->client->exists($deep, $this->admin));
    }

    public function testAddOrModifyAddsThenModifies(): void
    {
        $dn = $this->dn('uid=upsert');
        $this->client->addOrModify(new LdapAddOrModify($this->person('upsert', ['description' => ['v1']])), $this->admin);
        $this->assertSame(['v1'], $this->client->find($dn, $this->admin)?->values('description'));

        $this->client->addOrModify(new LdapAddOrModify($this->person('upsert', ['description' => ['v2']])), $this->admin);
        $this->assertSame(['v2'], $this->client->find($dn, $this->admin)?->values('description'));
    }

    public function testRenameAndMoveWithModifyDn(): void
    {
        $this->client->add($this->person('old'), $this->admin);
        $unit = $this->dn('ou=target');
        $this->client->add(new LdapEntry($unit, ['objectClass' => ['organizationalUnit'], 'ou' => ['target']]), $this->admin);

        $this->client->modifyDn(new LdapModifyDNRequest($this->dn('uid=old'), $this->dn('uid=renamed')), $this->admin);
        $this->assertFalse($this->client->exists($this->dn('uid=old'), $this->admin));
        $renamed = $this->client->find($this->dn('uid=renamed'), $this->admin);
        $this->assertSame(['renamed'], $renamed?->values('uid'), 'old RDN value must be deleted');

        $this->client->modifyDn(new LdapModifyDNRequest($this->dn('uid=renamed'), $unit->child('uid=renamed')), $this->admin);
        $this->assertTrue($this->client->exists($unit->child('uid=renamed'), $this->admin));
        $this->assertFalse($this->client->exists($this->dn('uid=renamed'), $this->admin));
    }

    public function testKeepingTheOldRdnValue(): void
    {
        $this->client->add($this->person('keep'), $this->admin);
        $this->client->modifyDn(
            new LdapModifyDNRequest($this->dn('uid=keep'), $this->dn('uid=kept'), deleteOldRdn: false),
            $this->admin,
        );
        $entry = $this->client->find($this->dn('uid=kept'), $this->admin);
        $this->assertEqualsCanonicalizing(['keep', 'kept'], $entry?->values('uid') ?? []);
    }
}
