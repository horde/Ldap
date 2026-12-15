<?php

declare(strict_types=1);

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdifException;
use Horde\Ldap\LdifReader;
use Horde\Ldap\LdifWriter;
use Horde\Ldap\ModifyOperation;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(LdifReader::class)]
#[CoversClass(LdifWriter::class)]
#[CoversClass(LdapClient::class)]
class LdifReaderWriterTest extends TestCase
{
    /**
     * @return list<object>
     */
    private function read(string $ldif): array
    {
        return iterator_to_array(LdifReader::fromString($ldif), false);
    }

    public function testReadsContentRecords(): void
    {
        $records = $this->read(<<<'LDIF'
            version: 1
            # a comment
            #  folded comment
            dn: uid=a,dc=x
            objectClass: top
            objectClass: person
            cn: A very long
              value
            description:: w6RvdQ==
            Mail: a@x
            mail: b@x

            dn:: dWlkPWIsZGM9eA==
            uid: b
            LDIF);

        $this->assertCount(2, $records);
        $this->assertInstanceOf(LdapEntry::class, $records[0]);
        $this->assertSame('uid=a,dc=x', (string) $records[0]->dn());
        $this->assertSame(['top', 'person'], $records[0]->values('objectclass'));
        $this->assertSame('A very long value', $records[0]->first('cn'));
        $this->assertSame('äou', $records[0]->first('description'));
        $this->assertSame(['a@x', 'b@x'], $records[0]->values('mail'));
        $this->assertSame('uid=b,dc=x', (string) $records[1]->dn());
    }

    public function testReadsChangeRecords(): void
    {
        $records = $this->read(<<<'LDIF'
            dn: uid=a,dc=x
            changetype: add
            objectClass: top

            dn: uid=a,dc=x
            changetype: modify
            replace: mail
            mail: n@x
            -
            delete: description
            -
            add: cn
            cn: one
            cn: two
            -

            dn: uid=a,ou=old,dc=x
            changetype: moddn
            newrdn: uid=b
            deleteoldrdn: 0
            newsuperior: ou=new,dc=x

            dn: uid=b,dc=x
            changetype: delete
            LDIF);

        $this->assertInstanceOf(LdapAddRequest::class, $records[0]);
        $this->assertInstanceOf(LdapModifyRequest::class, $records[1]);
        $ops = array_map(fn($m) => $m->operation->value . ':' . $m->attribute . ':' . implode(',', $m->values), $records[1]->modifications);
        $this->assertSame(['replace:mail:n@x', 'delete:description:', 'add:cn:one,two'], $ops);
        $this->assertSame(ModifyOperation::Delete, $records[1]->modifications[1]->operation);
        $this->assertInstanceOf(LdapModifyDNRequest::class, $records[2]);
        $this->assertSame('uid=b,ou=new,dc=x', (string) $records[2]->newDn);
        $this->assertFalse($records[2]->deleteOldRdn);
        $this->assertInstanceOf(LdapDeleteRequest::class, $records[3]);
    }

    public function testRejectsUnsafeOrMalformedInput(): void
    {
        foreach ([
            "dn: cn=a\njpegPhoto:< file:///etc/passwd\n",
            "dn: cn=a\ncontrol: 1.2.3\ncn: a\n",
            "cn: a\n",
            "dn: cn=a\ndescription:: !!!\n",
            "version: 2\n\ndn: cn=a\ncn: a\n",
            "dn: cn=a\nchangetype: bogus\n",
        ] as $ldif) {
            try {
                $this->read($ldif);
                $this->fail('expected exception for ' . $ldif);
            } catch (LdifException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testWriterEncodesAndFolds(): void
    {
        $entry = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), [
            'cn' => [' lead', 'trail ', 'plain', ''],
            'description' => ['ünï', str_repeat('x', 100)],
        ]);
        $ldif = (new LdifWriter())->write([$entry]);

        $this->assertStringStartsWith("version: 1\n\ndn: uid=a,dc=x\n", $ldif);
        $this->assertStringContainsString('cn:: ' . base64_encode(' lead'), $ldif);
        $this->assertStringContainsString("cn: plain\ncn: \n", $ldif);
        foreach (explode("\n", $ldif) as $line) {
            $this->assertLessThanOrEqual(76, strlen($line));
        }
    }

    public function testRoundTrip(): void
    {
        $records = [
            new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['objectClass' => ['top'], 'description' => ["multi\nline", str_repeat('é', 80)]]),
            LdapModifyRequest::for('uid=a,dc=x')->replace('mail', 'a@x')->delete('description')->add('cn', 'x', 'y'),
            new LdapModifyDNRequest('uid=a,ou=o,dc=x', 'uid=b,ou=p,dc=x', false),
            new LdapDeleteRequest('uid=b,ou=p,dc=x'),
        ];
        $writer = new LdifWriter();
        $first = $writer->write($records);
        $parsed = $this->read($first);

        $this->assertCount(4, $parsed);
        $this->assertSame($records[0]->values('description'), $parsed[0]->values('description'));
        $this->assertSame($first, $writer->write($parsed));
    }

    public function testClientImport(): void
    {
        $adapter = new FakeLdapAdapter();
        $client = LdapClient::over(new LdapConnection($adapter, new LdapConnectionConfig('ldap.test')));
        $count = $client->import(LdifReader::fromString(<<<'LDIF'
            dn: uid=a,dc=x
            objectClass: top

            dn: uid=a,dc=x
            changetype: modify
            replace: cn
            cn: A

            dn: uid=a,dc=x
            changetype: delete
            LDIF), LdapPasswordBind::anonymous());

        $this->assertSame(3, $count);
        $this->assertSame(
            ['add uid=a,dc=x', 'modify uid=a,dc=x', 'delete uid=a,dc=x'],
            array_values(array_filter($adapter->calls, fn($c) => !str_starts_with($c, 'connect') && !str_starts_with($c, 'bind'))),
        );
    }
}
