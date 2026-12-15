<?php

declare(strict_types=1);

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\InvalidLdapSchemaException;
use Horde\Ldap\LdapAttributeType;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapClientOptions;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapEntryManager;
use Horde\Ldap\LdapObjectClass;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapSchema;
use Horde\Ldap\LdapSchemaParser;
use Horde\Ldap\LdapSchemaRepository;
use Horde\Ldap\ObjectClassKind;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use InvalidArgumentException;

#[CoversClass(LdapSchema::class)]
#[CoversClass(LdapSchemaParser::class)]
#[CoversClass(LdapAttributeType::class)]
#[CoversClass(LdapObjectClass::class)]
#[CoversClass(LdapClient::class)]
#[CoversClass(LdapSchemaRepository::class)]
#[CoversClass(LdapEntryManager::class)]
class LdapSchemaTest extends TestCase
{
    private function subschema(): LdapEntry
    {
        return new LdapEntry(LdapDn::fromString('cn=Subschema'), [
            'attributeTypes' => [
                "( 2.5.4.41 NAME 'name' DESC 'name' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
                "( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )",
                "( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
                "( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'userid' ) SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )",
                "( 2.5.4.35 NAME 'userPassword' SYNTAX 1.3.6.1.4.1.1466.115.121.1.40{128} )",
                "( 2.5.18.1 NAME 'createTimestamp' SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation )",
                "( 0.9.2342.19200300.100.1.3 NAME 'mail' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 2.5.4.0 NAME 'objectClass' SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
            ],
            'objectClasses' => [
                "( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
                "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword ) )",
                "( 2.5.6.7 NAME 'inetOrgPerson' DESC 'org person' SUP person STRUCTURAL MAY ( mail $ uid ) )",
                "( 1.1.1.1 NAME 'mailAux' AUXILIARY MAY mail )",
            ],
            'ldapSyntaxes' => ["( 1.3.6.1.4.1.1466.115.121.1.15 DESC 'Directory String' )"],
        ]);
    }

    public function testParserReadsAllConstructs(): void
    {
        $parsed = LdapSchemaParser::parse("( 1.2.3 NAME ( 'a' 'b' ) DESC 'it\\27s' SINGLE-VALUE X-ORIGIN 'test' MAY ( x $ y ) )");
        $this->assertSame('1.2.3', $parsed['oid']);
        $this->assertSame(['a', 'b'], $parsed['values']['name']);
        $this->assertSame("it's", $parsed['values']['desc'][0]);
        $this->assertSame(['single-value'], $parsed['flags']);
        $this->assertSame(['x', 'y'], $parsed['values']['may']);
        $this->assertSame(['test'], $parsed['values']['x-origin']);
    }

    public function testParserRejectsGarbage(): void
    {
        $this->expectException(InvalidLdapSchemaException::class);
        LdapSchemaParser::parse('NAME foo');
    }

    public function testLookupAndAttributeDetails(): void
    {
        $schema = LdapSchema::fromEntry($this->subschema());
        $cn = $schema->attributeType('COMMONNAME');
        $this->assertSame('cn', $cn?->name());
        $this->assertSame($cn, $schema->attributeType('2.5.4.3'));
        $name = $schema->attributeType('name');
        $this->assertSame(32768, $name?->maxLength);
        $this->assertSame(LdapAttributeType::SYNTAX_DIRECTORY_STRING, $name?->syntax);
        $this->assertCount(1, $schema->syntaxes);
        $this->assertSame(ObjectClassKind::Abstract, $schema->objectClass('TOP')?->kind);
    }

    public function testMustMayInheritance(): void
    {
        $schema = LdapSchema::fromEntry($this->subschema());
        $this->assertSame(['sn', 'cn', 'objectClass'], $schema->must('inetOrgPerson'));
        $this->assertSame([], $schema->must('inetOrgPerson', inherited: false));
        $this->assertSame(['mail', 'uid', 'userPassword'], $schema->may('inetOrgPerson'));
        $this->assertSame(['person', 'top'], array_map(fn($c) => $c->name(), $schema->superclasses('inetOrgPerson')));
    }

    public function testUnknownClassThrows(): void
    {
        $this->expectException(InvalidArgumentException::class);
        LdapSchema::fromEntry($this->subschema())->must('nope');
    }

    public function testBinaryDetection(): void
    {
        $schema = LdapSchema::fromEntry($this->subschema());
        $this->assertTrue($schema->isBinary('userPassword'));
        $this->assertFalse($schema->isBinary('cn'));
        $this->assertFalse($schema->isBinary('undefinedThing'));
    }

    public function testViolations(): void
    {
        $schema = LdapSchema::fromEntry($this->subschema());
        $dn = LdapDn::fromString('uid=a,dc=x');

        $valid = new LdapEntry($dn, ['objectClass' => ['inetOrgPerson'], 'cn' => ['A'], 'sn' => ['S'], 'mail' => ['a@x']]);
        $this->assertSame([], $schema->violations($valid));

        $bad = new LdapEntry($dn, [
            'objectClass' => ['person', 'bogus'],
            'cn' => ['A', 'B'],
            'mail' => ['a@x'],
            'createTimestamp' => ['x'],
            'whatever' => ['1'],
        ]);
        $problems = $schema->violations($bad);
        $this->assertContains('Unknown objectClass bogus', $problems);
        $this->assertContains('Missing required attribute sn', $problems);
        $this->assertContains('Attribute mail is not allowed by the objectClasses', $problems);
        $this->assertContains('Attribute createTimestamp is not user modifiable', $problems);
        $this->assertContains('Unknown attribute type whatever', $problems);
        $this->assertNotContains('Attribute cn is single-valued', $problems);

        $this->assertSame(['entry has no objectClass'], $schema->violations(new LdapEntry($dn, ['cn' => ['A']])));
    }

    public function testClientReadsAndCachesSubschema(): void
    {
        $adapter = new FakeLdapAdapter();
        $adapter->schemaEntry = $this->subschema();
        $client = LdapClient::over(new LdapConnection($adapter, new LdapConnectionConfig('ldap.test')));
        $bind = LdapPasswordBind::anonymous();

        $schema = $client->schema($bind);
        $this->assertTrue($schema->hasObjectClass('person'));
        $this->assertSame($schema, $client->schema($bind));
        $this->assertSame(1, $adapter->schemaReads);
        $client->schema($bind, refresh: true);
        $this->assertSame(2, $adapter->schemaReads);
    }

    public function testSchemaValidatedAddIsOptIn(): void
    {
        $adapter = new FakeLdapAdapter();
        $adapter->schemaEntry = $this->subschema();
        $config = new LdapConnectionConfig('ldap.test');
        $bind = LdapPasswordBind::anonymous();
        $invalid = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['objectClass' => ['person'], 'cn' => ['A']]);
        $valid = new LdapEntry(LdapDn::fromString('uid=a,dc=x'), ['objectClass' => ['person'], 'cn' => ['A'], 'sn' => ['S']]);

        $plain = LdapClient::over(new LdapConnection($adapter, $config));
        $plain->add($invalid, $bind);
        $this->assertSame(0, $adapter->schemaReads);

        $validating = LdapClient::over(new LdapConnection($adapter, $config), new LdapClientOptions(validateSchema: true));
        $validating->add($valid, $bind);
        try {
            $validating->add($invalid, $bind);
            $this->fail('expected schema violation');
        } catch (\Horde\Ldap\LdapStrictModeException $e) {
            $this->assertStringContainsString('Missing required attribute sn', $e->getMessage());
        }
        $validating->add($invalid, $bind, validateSchema: false);
        $plain->add($valid, $bind, validateSchema: true);

        $lenient = LdapClient::over(new LdapConnection($adapter, $config), new LdapClientOptions(strict: false, validateSchema: true));
        $lenient->add($invalid, $bind);
        // one read per client that validated; the lenient client never does
        $this->assertSame(2, $adapter->schemaReads);
    }

    public function testLenientClientSkipsBrokenDefinitions(): void
    {
        $adapter = new FakeLdapAdapter();
        $adapter->schemaEntry = new LdapEntry(LdapDn::fromString('cn=Subschema'), [
            'objectClasses' => ['garbage', "( 2.5.6.0 NAME 'top' ABSTRACT )"],
        ]);
        $client = LdapClient::over(new LdapConnection($adapter, new LdapConnectionConfig('ldap.test')), new LdapClientOptions(strict: false));

        $this->assertCount(1, $client->schema(LdapPasswordBind::anonymous())->objectClasses);
    }

    public function testResetForgetsCachedMetadata(): void
    {
        $adapter = new FakeLdapAdapter();
        $adapter->schemaEntry = $this->subschema();
        $client = LdapClient::over(new LdapConnection($adapter, new LdapConnectionConfig('ldap.test')));
        $bind = LdapPasswordBind::anonymous();

        $client->schema($bind);
        $client->schemas()->reset();
        $client->schema($bind);
        $this->assertSame(2, $adapter->schemaReads);
        $this->assertSame(2, $adapter->rootDseReads);
    }
}
