<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Integration;

use Horde\Ldap\ExtPhpLdapAdapter;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\TlsMode;
use PHPUnit\Framework\TestCase;

/**
 * Base for tests against a real directory server suite "integration".
 *
 * Configured only through environment variables.
 *
 * Without HORDE_LDAP_TEST_HOST every test is skipped.
 * Each test works in its own scratch container below the base DN and removes it afterwards
 *
 *   HORDE_LDAP_TEST_HOST       required  Host name or address
 *   HORDE_LDAP_TEST_BASE_DN    required  Existing entry the scratch container is created under
 *   HORDE_LDAP_TEST_BIND_DN    required  Account with write access below the base DN
 *   HORDE_LDAP_TEST_BIND_PW    required  Its password
 *   HORDE_LDAP_TEST_PORT       optional  Default 389 (636 for ldaps)
 *   HORDE_LDAP_TEST_TLS        optional  "none" (default), "starttls" or "ldaps"
 *   HORDE_LDAP_TEST_TLS_VERIFY optional  0 to accept self-signed certificates. Default 1
 *   HORDE_LDAP_TEST_TLS_CA     optional  CA file for certificate verification
 *
 * Servers need Simple Paged Results. Tests for the sort control check the
 * root DSE and skip when it is not advertised.
 */
abstract class IntegrationTestCase extends TestCase
{
    protected LdapClient $client;
    protected LdapPasswordBind $admin;
    protected LdapDn $scratch;
    protected LdapConnectionConfig $config;
    protected string $baseDn;

    protected function setUp(): void
    {
        if (!extension_loaded('ldap')) {
            $this->markTestSkipped('ext-ldap is not loaded');
        }
        $env = self::env();
        if ($env['HOST'] === null) {
            $this->markTestSkipped('HORDE_LDAP_TEST_HOST is not set. Integration tests need a directory server');
        }
        $missing = array_keys(array_filter(
            ['BASE_DN' => $env['BASE_DN'], 'BIND_DN' => $env['BIND_DN'], 'BIND_PW' => $env['BIND_PW']],
            static fn(?string $v): bool => $v === null,
        ));
        if ($missing !== []) {
            $this->fail('Missing environment: HORDE_LDAP_TEST_' . implode(', HORDE_LDAP_TEST_', $missing));
        }

        $tls = TlsMode::from($env['TLS'] ?? 'none');
        $this->config = new LdapConnectionConfig(
            hosts: $env['HOST'],
            port: (int) ($env['PORT'] ?? ($tls === TlsMode::Ldaps ? 636 : 389)),
            tls: $tls,
            tlsVerifyPeer: ($env['TLS_VERIFY'] ?? '1') !== '0',
            tlsCaFile: $env['TLS_CA'],
        );
        $this->baseDn = (string) $env['BASE_DN'];
        $this->admin = LdapPasswordBind::forDn((string) $env['BIND_DN'], (string) $env['BIND_PW']);
        $this->client = $this->newClient();

        $this->scratch = LdapDn::fromString($this->baseDn)->child('ou=it-' . bin2hex(random_bytes(4)));
        $this->client->add(new LdapEntry($this->scratch, [
            'objectClass' => ['top', 'organizationalUnit'],
            'ou' => [$this->scratch->rdnAttributes()['ou']],
        ]), $this->admin);
    }

    protected function tearDown(): void
    {
        if (isset($this->scratch)) {
            $this->newClient(strict: false)->delete(new LdapDeleteRequest($this->scratch, recursive: true), $this->admin);
        }
    }

    /**
     * A client with its own connection, so tests can drop and compare connections.
     */
    protected function newClient(bool $strict = true, ?LdapConnectionConfig $config = null): LdapClient
    {
        return LdapClient::over(
            new LdapConnection(new ExtPhpLdapAdapter(), $config ?? $this->config),
            new LdapClientOptions(strict: $strict),
        );
    }

    protected function dn(string $rdn): LdapDn
    {
        return $this->scratch->child($rdn);
    }

    /**
     * A person entry below the scratch container.
     *
     * @param array<string, list<string>|string> $extra
     */
    protected function person(string $uid, array $extra = [], ?LdapDn $parent = null): LdapEntry
    {
        return new LdapEntry(($parent ?? $this->scratch)->child('uid=' . $uid), [
            'objectClass' => ['top', 'person', 'organizationalPerson', 'inetOrgPerson'],
            'uid' => [$uid],
            'cn' => ['Person ' . $uid],
            'sn' => ['Sn' . $uid],
            ...$extra,
        ]);
    }

    /**
     * Adds uid0001...uidNNNN people below the scratch container.
     *
     * @return list<string> the uids
     */
    protected function populate(int $count, string $prefix = 'p'): array
    {
        $uids = [];
        for ($i = 1; $i <= $count; $i++) {
            $uid = sprintf('%s%04d', $prefix, $i);
            $this->client->add($this->person($uid), $this->admin);
            $uids[] = $uid;
        }

        return $uids;
    }

    /**
     * @return array<string, ?string>
     */
    private static function env(): array
    {
        $read = static fn(string $name): ?string => (($v = getenv('HORDE_LDAP_TEST_' . $name)) === false || $v === '') ? null : $v;

        return array_combine(
            ['HOST', 'PORT', 'TLS', 'TLS_VERIFY', 'TLS_CA', 'BASE_DN', 'BIND_DN', 'BIND_PW'],
            array_map($read, ['HOST', 'PORT', 'TLS', 'TLS_VERIFY', 'TLS_CA', 'BASE_DN', 'BIND_DN', 'BIND_PW']),
        );
    }
}
