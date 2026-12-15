<?php

declare(strict_types=1);

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\InvalidLdapDnException;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapSortKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use InvalidArgumentException;

#[CoversClass(LdapDn::class)]
#[CoversClass(LdapFilter::class)]
class LdapDnFilterTest extends TestCase
{
    public function testDnNavigation(): void
    {
        $dn = LdapDn::fromString('cn=John\, Doe,ou=People,dc=example,dc=com');
        $this->assertSame('cn=John\, Doe', $dn->rdn());
        $this->assertSame('ou=People,dc=example,dc=com', (string) $dn->parent());
        $this->assertSame(4, $dn->depth());
        $this->assertTrue($dn->isDescendantOf(LdapDn::fromString('DC=Example,DC=com')));
        $this->assertFalse($dn->isDescendantOf($dn));
    }

    public function testDnEqualityIsNormalized(): void
    {
        $this->assertTrue(LdapDn::fromString('CN=a+UID=b,DC=x')->equals('uid=B+cn=A, dc=x'));
        $this->assertFalse(LdapDn::fromString('cn=a,dc=x')->equals('cn=a,dc=y'));
    }

    public function testDnEscapingRoundTrip(): void
    {
        $dn = LdapDn::fromRdn('cn', 'a,b+c', 'dc=x');
        $this->assertSame('cn=a\,b\+c,dc=x', (string) $dn);
        $this->assertSame(2, $dn->depth());
        $this->assertSame('\ lead', LdapDn::escapeValue(' lead'));
    }

    public function testDnEscapesControlCharactersAndTrailingSpace(): void
    {
        $this->assertSame('a\01b', LdapDn::escapeValue("a\x01b"));
        $this->assertSame('\\\\\ ', LdapDn::escapeValue("\\ "));
    }

    public function testInvalidDn(): void
    {
        $this->expectException(InvalidLdapDnException::class);
        LdapDn::fromString('not a dn');
    }

    public function testFilterEscapesValues(): void
    {
        $this->assertSame('(cn=a\28b\29\2a\5c)', (string) LdapFilter::equals('cn', 'a(b)*\\'));
        $this->assertSame(
            '(|(uid=x)(!(mail=*)))',
            (string) LdapFilter::anyOf(LdapFilter::equals('uid', 'x'), LdapFilter::not(LdapFilter::present('mail'))),
        );
    }

    public function testFilterRejectsInjectionInAttribute(): void
    {
        $this->expectException(InvalidArgumentException::class);
        LdapFilter::equals('cn)(uid', 'x');
    }

    public function testRawFilterMustBeBalanced(): void
    {
        $this->assertSame('(a=b)', (string) LdapFilter::raw('(a=b)'));
        $this->expectException(InvalidArgumentException::class);
        LdapFilter::raw('(a=b)(c=d)');
    }

    public function testSortKeysParseAndRender(): void
    {
        $query = LdapQuery::in('dc=e')->sortBy('sn', '-givenName:caseIgnoreOrderingMatch', LdapSortKey::desc('uid'))->paged(5);
        $this->assertSame(['sn', '-givenName:caseIgnoreOrderingMatch', '-uid'], array_map('strval', $query->sort));
        $this->assertTrue($query->sortCritical);
        $this->assertSame([], LdapQuery::in('dc=e')->sortBy('sn')->sortBy()->sort);
        $this->assertSame($query->sort, $query->rewound()->sort);
    }

    public function testInvalidSortAttributeIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        LdapSortKey::parse('s n');
    }
}
