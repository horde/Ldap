<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDirectory;
use Horde\Ldap\LdapDirectoryManager;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapEntryManager;
use Horde\Ldap\LdapNoSuchObjectException;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQueryRunner;
use Horde\Ldap\LdapSchemaRepository;
use Horde\Ldap\LdapStrictModeException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Exercises the orchestration collaborator directly, wired from its
 * dependencies rather than through LdapClient.
 */
#[CoversClass(LdapDirectory::class)]
class LdapDirectoryTest extends TestCase
{
    private FakeLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FakeLdapAdapter([]);
    }

    private function directory(bool $strict = true): LdapDirectory
    {
        $connection = new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test'));
        $options = new LdapClientOptions(strict: $strict);
        $reader = new LdapQueryRunner($connection, $options);
        $writer = new LdapEntryManager($connection, $options, $reader, new LdapSchemaRepository($connection, $reader, $options));

        return new LdapDirectory($options, $reader, $writer);
    }

    public function testImplementsDirectoryManager(): void
    {
        $this->assertInstanceOf(LdapDirectoryManager::class, $this->directory());
    }

    public function testCopyMissingSourceDependsOnStrictness(): void
    {
        $this->adapter->byBase['uid=q,dc=e'] = [];
        $this->assertNull($this->directory(strict: false)->copy('uid=q,dc=e', 'uid=r,dc=e', LdapPasswordBind::anonymous()));
        $this->expectException(LdapNoSuchObjectException::class);
        $this->directory()->copy('uid=q,dc=e', 'uid=r,dc=e', LdapPasswordBind::anonymous());
    }

    public function testMoveUsesModifyDn(): void
    {
        $new = $this->directory()->move('uid=a,dc=e', 'ou=x,dc=e', LdapPasswordBind::anonymous());
        $this->assertSame('uid=a,ou=x,dc=e', (string) $new);
        $this->assertContains('modifyDn uid=a,dc=e -> uid=a,ou=x,dc=e', $this->adapter->calls);
    }

    public function testStrictMoveOntoItselfFails(): void
    {
        $this->expectException(LdapStrictModeException::class);
        $this->directory()->move('uid=a,dc=e', 'dc=e', LdapPasswordBind::anonymous());
    }

    public function testImportAppliesRecordsInOrder(): void
    {
        $records = [
            new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a']]),
            new LdapEntry(LdapDn::fromString('uid=b,dc=e'), ['objectClass' => ['top'], 'uid' => ['b']]),
        ];
        $this->assertSame(2, $this->directory()->import($records, LdapPasswordBind::anonymous()));
        $this->assertSame(['add uid=a,dc=e', 'add uid=b,dc=e'], array_values(array_filter(
            $this->adapter->calls,
            static fn(string $c): bool => str_starts_with($c, 'add '),
        )));
    }
}
