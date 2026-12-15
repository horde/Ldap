<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapAddOrModify;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapEntryManager;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQueryRunner;
use Horde\Ldap\LdapSchemaRepository;
use Horde\Ldap\LdapStrictModeException;
use Horde\Ldap\LdapWriter;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Exercises the write collaborator directly (not through the facade), so its
 * strict-mode guards and recursive delete are covered independently of
 * LdapClient.
 */
#[CoversClass(LdapEntryManager::class)]
#[CoversClass(LdapClientOptions::class)]
class LdapEntryManagerTest extends TestCase
{
    private FakeLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FakeLdapAdapter([]);
    }

    private function writer(bool $strict = true): LdapEntryManager
    {
        $connection = new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test'));
        $options = new LdapClientOptions(strict: $strict);
        $reader = new LdapQueryRunner($connection, $options);

        return new LdapEntryManager(
            $connection,
            $options,
            $reader,
            new LdapSchemaRepository($connection, $reader, $options),
        );
    }

    private function bind(): LdapPasswordBind
    {
        return LdapPasswordBind::anonymous();
    }

    public function testImplementsWriter(): void
    {
        $this->assertInstanceOf(LdapWriter::class, $this->writer());
    }

    public function testStrictAddRequiresObjectClass(): void
    {
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['uid' => ['a']]);
        $this->expectException(LdapStrictModeException::class);
        $this->writer()->add($entry, $this->bind());
    }

    public function testLenientAddWithoutObjectClassIsSent(): void
    {
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['uid' => ['a']]);
        $this->writer(strict: false)->add($entry, $this->bind());
        $this->assertContains('add uid=a,dc=e', $this->adapter->calls);
    }

    public function testStrictEmptyModifyThrows(): void
    {
        $this->expectException(LdapStrictModeException::class);
        $this->writer()->modify(LdapModifyRequest::for('uid=a,dc=e'), $this->bind());
    }

    public function testLenientEmptyModifyIsNoOp(): void
    {
        $this->writer(strict: false)->modify(LdapModifyRequest::for('uid=a,dc=e'), $this->bind());
        $this->assertSame(
            [],
            array_values(array_filter($this->adapter->calls, static fn(string $c): bool => str_starts_with($c, 'modify '))),
        );
    }

    public function testRecursiveDeleteRemovesChildrenLeavesFirst(): void
    {
        $this->adapter->byBase = [
            'one:ou=a,dc=e' => [new LdapEntry(LdapDn::fromString('cn=kid,ou=a,dc=e'), ['cn' => ['kid']])],
            'one:cn=kid,ou=a,dc=e' => [],
        ];
        $this->writer()->delete(new LdapDeleteRequest(LdapDn::fromString('ou=a,dc=e'), recursive: true), $this->bind());

        $deletes = array_values(array_filter($this->adapter->calls, static fn(string $c): bool => str_starts_with($c, 'delete ')));
        $this->assertSame(['delete cn=kid,ou=a,dc=e', 'delete ou=a,dc=e'], $deletes);
    }

    public function testAddOrModifyFallsBackToModifyOnExistingEntry(): void
    {
        $this->adapter->failAddAt = 'uid=a,dc=e';
        $model = new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a'], 'cn' => ['A']]);
        $this->writer()->addOrModify(new LdapAddOrModify($model), $this->bind());

        $this->assertContains('add uid=a,dc=e', $this->adapter->calls);
        $this->assertContains('modify uid=a,dc=e', $this->adapter->calls);
    }
}
