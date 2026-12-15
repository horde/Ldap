<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Integration;

use Horde\Ldap\LdapBindException;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapStrictModeException;
use PHPUnit\Framework\Attributes\CoversNothing;

#[CoversNothing]
class ConnectionIntegrationTest extends IntegrationTestCase
{
    private function userBind(string $uid = 'binder', string $password = 'pw-secret-1'): LdapPasswordBind
    {
        $entry = $this->person($uid, ['userPassword' => [$password]]);
        $this->client->add($entry, $this->admin);

        return LdapPasswordBind::forDn((string) $entry->dn(), $password);
    }

    public function testConnectsLazilyAndReportsDetails(): void
    {
        $client = $this->newClient();
        $this->assertFalse($client->connection()->isConnected());
        $this->assertNull($client->connection()->lastBind());

        $this->assertTrue($client->exists($this->baseDn, $this->admin));

        $connection = $client->connection();
        $this->assertTrue($connection->isConnected());
        $this->assertSame(3, $connection->protocolVersion());
        $this->assertTrue($connection->isBoundTo($this->admin));
        $this->assertNotNull($connection->id());
        $this->assertSame($this->config->tls !== \Horde\Ldap\TlsMode::None, $connection->isTlsActive());
    }

    public function testRebindsOnlyWhenTheBindContextChanges(): void
    {
        $user = $this->userBind();
        $client = $this->newClient();
        $connection = $client->connection();

        $client->find($this->baseDn, $this->admin);
        $id = $connection->id();
        $this->assertTrue($connection->isBoundTo($this->admin));
        $this->assertFalse($connection->isBoundTo($user));

        $client->find($this->scratch, $user);
        $this->assertTrue($connection->isBoundTo($user));
        $this->assertFalse($connection->isBoundTo($this->admin));

        $client->find($this->baseDn, $this->admin);
        $this->assertTrue($connection->isBoundTo($this->admin));
        $this->assertSame($id, $connection->id(), 'binding must not reconnect');
    }

    public function testWrongPasswordIsABindException(): void
    {
        $this->userBind();
        $wrong = LdapPasswordBind::forDn((string) $this->dn('uid=binder'), 'not-the-password');
        $this->expectException(LdapBindException::class);
        $this->newClient()->find($this->scratch, $wrong);
    }

    public function testFailedBindIsNotRemembered(): void
    {
        $this->userBind();
        $wrong = LdapPasswordBind::forDn((string) $this->dn('uid=binder'), 'not-the-password');
        $client = $this->newClient();
        try {
            $client->find($this->scratch, $wrong);
            $this->fail('Bind with a wrong password must fail');
        } catch (LdapBindException) {
        }
        $this->assertFalse($client->connection()->isBoundTo($wrong));
        $this->assertTrue($client->exists($this->baseDn, $this->admin));
    }

    public function testDisconnectAndTransparentReconnect(): void
    {
        $client = $this->newClient();
        $client->find($this->baseDn, $this->admin);
        $client->connection()->disconnect();
        $this->assertFalse($client->connection()->isConnected());

        $this->assertTrue($client->exists($this->baseDn, $this->admin));
        $this->assertTrue($client->connection()->isBoundTo($this->admin));
    }

    public function testRootDseAndSchema(): void
    {
        $dse = $this->client->rootDse($this->admin);
        $this->assertTrue($dse->supportsPaging(), 'Server must support Simple Paged Results');
        $this->assertTrue($dse->supportsVersion(3));
        $base = LdapDn::fromString($this->baseDn);
        $this->assertNotEmpty(array_filter(
            $dse->namingContextDns(),
            static fn(LdapDn $context): bool => $base->equals($context) || $base->isDescendantOf($context),
        ), 'base DN must lie in a naming context');

        $schema = $this->client->schema($this->admin);
        $this->assertTrue($schema->hasObjectClass('inetOrgPerson'));
        $this->assertContains('sn', array_map('strtolower', $schema->must('person')));
    }

    public function testSchemaValidationRejectsViolationsBeforeSending(): void
    {
        $client = \Horde\Ldap\LdapClient::over(
            $this->client->connection(),
            new LdapClientOptions(validateSchema: true),
        );
        $noSn = new LdapEntry($this->dn('uid=nosn'), [
            'objectClass' => ['top', 'person'],
            'uid' => ['nosn'],
            'cn' => ['No Sn'],
        ]);
        try {
            $client->add($noSn, $this->admin);
            $this->fail('Schema violation expected');
        } catch (LdapStrictModeException $e) {
            $this->assertStringContainsString('violates the schema', $e->getMessage());
        }
        $this->assertFalse($this->client->exists($noSn->dn(), $this->admin), 'Entry must not have been sent');
    }
}
