<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\BindIdentityFingerprint;
use Horde\Ldap\LdapCertificateBind;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapSaslBind;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\CoversTrait;
use PHPUnit\Framework\TestCase;

#[CoversClass(LdapPasswordBind::class)]
#[CoversClass(LdapSaslBind::class)]
#[CoversClass(LdapCertificateBind::class)]
#[CoversClass(LdapConnection::class)]
#[CoversTrait(BindIdentityFingerprint::class)]
class BindIdentityTest extends TestCase
{
    public function testDisplayNameIsPlainAndCarriesNoFingerprint(): void
    {
        $bind = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'secret');

        $this->assertSame('cn=admin,dc=example,dc=com', (string) $bind);
    }

    public function testIdentityStartsWithDisplayNameAndCarriesFingerprint(): void
    {
        $bind = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'secret');

        $this->assertMatchesRegularExpression(
            '/^cn=admin,dc=example,dc=com#[0-9a-f]{12}$/',
            $bind->identity(),
        );
    }

    public function testSameDnDifferentPasswordShareDisplayButDifferInIdentity(): void
    {
        $a = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'one');
        $b = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'two');

        $this->assertSame((string) $a, (string) $b, 'Display name depends only on the DN');
        $this->assertNotSame($a->identity(), $b->identity(), 'Identity must distinguish the credential');
    }

    public function testSameCredentialsProduceStableIdentity(): void
    {
        $a = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'same');
        $b = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'same');

        $this->assertSame($a->identity(), $b->identity());
    }

    public function testIdentityIsNotReversibleToTheSecret(): void
    {
        $bind = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'TopSecret123');

        $this->assertStringNotContainsString('TopSecret123', $bind->identity());
    }

    public function testAnonymousBindHasStableIdentity(): void
    {
        $this->assertSame(
            LdapPasswordBind::anonymous()->identity(),
            LdapPasswordBind::anonymous()->identity(),
        );
        $this->assertSame('', (string) LdapPasswordBind::anonymous());
        $this->assertMatchesRegularExpression('/^#[0-9a-f]{12}$/', LdapPasswordBind::anonymous()->identity());
    }

    public function testNullAndEmptyPasswordDifferInSasl(): void
    {
        $noPassword = new LdapSaslBind('DIGEST-MD5', authcId: 'svc');
        $emptyPassword = new LdapSaslBind('DIGEST-MD5', authcId: 'svc', password: '');

        $this->assertSame((string) $noPassword, (string) $emptyPassword, 'Same display name');
        $this->assertNotSame($noPassword->identity(), $emptyPassword->identity());
    }

    public function testSaslRealmChangeChangesIdentityButNotDisplayName(): void
    {
        $a = new LdapSaslBind('GSSAPI', authcId: 'svc', realm: 'A');
        $b = new LdapSaslBind('GSSAPI', authcId: 'svc', realm: 'B');

        $this->assertSame((string) $a, (string) $b);
        $this->assertNotSame($a->identity(), $b->identity());
    }

    public function testCertificateBindIdentityVariesByAuthzId(): void
    {
        $a = new LdapCertificateBind(authzId: 'u:alice');
        $b = new LdapCertificateBind(authzId: 'u:bob');

        $this->assertNotSame($a->identity(), $b->identity());
        $this->assertMatchesRegularExpression('/#[0-9a-f]{12}$/', $a->identity());
        $this->assertSame('sasl:EXTERNAL:u:alice', (string) $a, 'Display name is fingerprint-free');
    }

    public function testConnectionRebindsWhenPasswordChangesForSameDn(): void
    {
        $adapter = new FakeLdapAdapter([]);
        $connection = new LdapConnection($adapter, new LdapConnectionConfig('ldap.test'));
        $client = LdapClient::over($connection, new LdapClientOptions(strict: false));
        $query = LdapQuery::in('dc=example,dc=com');

        $client->search($query, LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'old'));
        $client->search($query, LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'new'));

        $binds = array_values(array_filter(
            $adapter->calls,
            static fn(string $c): bool => str_starts_with($c, 'bind '),
        ));
        $this->assertSame(
            ['bind cn=admin,dc=example,dc=com', 'bind cn=admin,dc=example,dc=com'],
            $binds,
            'A changed password for the same DN must trigger a fresh bind, not reuse the stale one',
        );
    }

    public function testConnectionDoesNotRebindForIdenticalCredentials(): void
    {
        $adapter = new FakeLdapAdapter([]);
        $connection = new LdapConnection($adapter, new LdapConnectionConfig('ldap.test'));
        $client = LdapClient::over($connection, new LdapClientOptions(strict: false));
        $query = LdapQuery::in('dc=example,dc=com');
        $bind = LdapPasswordBind::forDn('cn=admin,dc=example,dc=com', 'same');

        $client->search($query, $bind);
        $client->search($query, $bind);

        $binds = array_filter($adapter->calls, static fn(string $c): bool => str_starts_with($c, 'bind '));
        $this->assertCount(1, $binds, 'Identical credentials must bind only once');
    }
}
