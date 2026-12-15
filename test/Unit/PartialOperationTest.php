<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapAlreadyExistsException;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapEntryManager;
use Horde\Ldap\LdapPartialOperationException;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\NonAtomicMovePolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(LdapClient::class)]
#[CoversClass(LdapEntryManager::class)]
#[CoversClass(LdapPartialOperationException::class)]
class PartialOperationTest extends TestCase
{
    private FakeLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FakeLdapAdapter([]);
    }

    private function client(NonAtomicMovePolicy $movePolicy = NonAtomicMovePolicy::Refuse): LdapClient
    {
        return LdapClient::over(
            new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test')),
            new LdapClientOptions(movePolicy: $movePolicy),
        );
    }

    /** A parent with two children, served for recursive copy. */
    private function seedSubtree(): void
    {
        $this->adapter->byBase = [
            'ou=a,dc=e' => [new LdapEntry(LdapDn::fromString('ou=a,dc=e'), ['objectClass' => ['top'], 'ou' => ['a']])],
            'one:ou=a,dc=e' => [
                new LdapEntry(LdapDn::fromString('cn=one,ou=a,dc=e'), ['objectClass' => ['top'], 'cn' => ['one']]),
                new LdapEntry(LdapDn::fromString('cn=two,ou=a,dc=e'), ['objectClass' => ['top'], 'cn' => ['two']]),
            ],
            'one:cn=one,ou=a,dc=e' => [],
            'one:cn=two,ou=a,dc=e' => [],
        ];
    }

    public function testPartialCopyReportsAppliedDns(): void
    {
        $this->seedSubtree();
        // Root copies fine; the first child fails.
        $this->adapter->failAddAt = 'cn=one,ou=a,dc=f';

        try {
            $this->client()->copy('ou=a,dc=e', 'ou=a,dc=f', LdapPasswordBind::anonymous(), recursive: true);
            $this->fail('Expected LdapPartialOperationException');
        } catch (LdapPartialOperationException $e) {
            $this->assertSame(['ou=a,dc=f'], array_map('strval', $e->completed()));
            $this->assertFalse($e->sourceRemoved());
            $this->assertInstanceOf(LdapAlreadyExistsException::class, $e->getPrevious());
        }
    }

    public function testFailureOnFirstEntryThrowsUnderlyingErrorNotPartial(): void
    {
        $this->adapter->byBase = ['uid=a,dc=e' => [new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a']])]];
        $this->adapter->failAddAt = 'uid=z,dc=e';

        // Nothing was applied, so the raw error surfaces (no partial wrapper).
        $this->expectException(LdapAlreadyExistsException::class);
        $this->client()->copy('uid=a,dc=e', 'uid=z,dc=e', LdapPasswordBind::anonymous());
    }

    public function testEmulatedMoveDeleteFailureReportsEntryAtBothDns(): void
    {
        $this->seedSubtree();
        $this->adapter->failModifyDn = 66;      // force the copy+delete fallback
        $this->adapter->failDeleteAt = 'ou=a,dc=e'; // copy succeeds, delete of original fails

        try {
            $this->client(NonAtomicMovePolicy::ClientSideCopyDelete)
                ->move('ou=a,dc=e', 'dc=f', LdapPasswordBind::anonymous(), recursive: true);
            $this->fail('Expected LdapPartialOperationException');
        } catch (LdapPartialOperationException $e) {
            $this->assertFalse($e->sourceRemoved(), 'Original still present -> source not removed');
            $this->assertSame(['ou=a,dc=f'], array_map('strval', $e->completed()));
            $this->assertStringContainsString('both', $e->getMessage());
            // The copy must have happened before the failed delete.
            $this->assertContains('add ou=a,dc=f', $this->adapter->calls);
        }
    }

    public function testImportStopsAndReportsAppliedRecords(): void
    {
        $records = [
            new LdapAddRequest(new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a']])),
            new LdapAddRequest(new LdapEntry(LdapDn::fromString('uid=b,dc=e'), ['objectClass' => ['top'], 'uid' => ['b']])),
            new LdapAddRequest(new LdapEntry(LdapDn::fromString('uid=c,dc=e'), ['objectClass' => ['top'], 'uid' => ['c']])),
        ];
        $this->adapter->failAddAt = 'uid=c,dc=e';

        try {
            $this->client()->import($records, LdapPasswordBind::anonymous());
            $this->fail('Expected LdapPartialOperationException');
        } catch (LdapPartialOperationException $e) {
            $this->assertSame(['uid=a,dc=e', 'uid=b,dc=e'], array_map('strval', $e->completed()));
            $this->assertStringContainsString('uid=c,dc=e', $e->getMessage());
        }
    }

    public function testImportFailingOnFirstRecordThrowsUnderlyingError(): void
    {
        $this->adapter->failAddAt = 'uid=a,dc=e';
        $this->expectException(LdapAlreadyExistsException::class);
        $this->client()->import(
            [new LdapAddRequest(new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a']]))],
            LdapPasswordBind::anonymous(),
        );
    }

    public function testSuccessfulImportReturnsCount(): void
    {
        $records = [
            new LdapAddRequest(new LdapEntry(LdapDn::fromString('uid=a,dc=e'), ['objectClass' => ['top'], 'uid' => ['a']])),
            new LdapDeleteRequest(LdapDn::fromString('uid=old,dc=e')),
        ];
        $this->assertSame(2, $this->client()->import($records, LdapPasswordBind::anonymous()));
    }
}
