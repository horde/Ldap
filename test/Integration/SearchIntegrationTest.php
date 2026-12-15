<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Integration;

use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapNoSuchObjectException;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapSortKey;
use Horde\Ldap\LdapStrictModeException;
use Horde\Ldap\SearchScope;
use PHPUnit\Framework\Attributes\CoversNothing;

#[CoversNothing]
class SearchIntegrationTest extends IntegrationTestCase
{
    private function people(): LdapQuery
    {
        return LdapQuery::in($this->scratch, LdapFilter::objectClass('inetOrgPerson'))->select('uid');
    }

    /**
     * @param iterable<LdapEntry> $entries
     * @return list<string>
     */
    private function uids(iterable $entries): array
    {
        $uids = [];
        foreach ($entries as $entry) {
            $uids[] = $entry->first('uid') ?? '';
        }

        return $uids;
    }

    private function skipUnlessSorting(): void
    {
        if (!$this->client->rootDse($this->admin)->supportsSorting()) {
            $this->markTestSkipped('Server does not advertise the server-side sort control');
        }
    }

    public function testScopes(): void
    {
        $this->populate(3);
        $this->client->add($this->person('child', parent: $this->dn('uid=p0001')), $this->admin);

        $base = $this->people()->scope(SearchScope::Base)->where(LdapFilter::any());
        $this->assertCount(1, $this->client->search($base, $this->admin));

        $one = $this->people()->scope(SearchScope::OneLevel);
        $this->assertEqualsCanonicalizing(['p0001', 'p0002', 'p0003'], $this->uids($this->client->entries($one, $this->admin)));

        $sub = $this->people()->scope(SearchScope::Subtree);
        $this->assertCount(4, iterator_to_array($this->client->entries($sub, $this->admin), false));
    }

    public function testFiltersAndAttributeSelection(): void
    {
        $this->populate(5);
        $result = $this->client->search(
            $this->people()->andWhere(LdapFilter::anyOf(
                LdapFilter::equals('uid', 'p0002'),
                LdapFilter::startsWith('uid', 'p0004'),
            ))->select('uid', 'sn'),
            $this->admin,
        );
        $this->assertEqualsCanonicalizing(['p0002', 'p0004'], $this->uids($result));
        $entry = $result->first();
        $this->assertNotNull($entry);
        $this->assertTrue($entry->has('sn'));
        $this->assertFalse($entry->has('cn'), 'Unrequested attributes must not be returned');
    }

    public function testSpecialCharactersInFilterValuesAreEscaped(): void
    {
        $value = 'a*(b)\\c';
        $this->client->add($this->person('special', ['description' => [$value]]), $this->admin);
        $this->populate(2);

        $result = $this->client->search($this->people()->andWhere(LdapFilter::equals('description', $value)), $this->admin);
        $this->assertSame(['special'], $this->uids($result));
    }

    public function testFindAndExists(): void
    {
        $this->populate(1);
        $entry = $this->client->find($this->dn('uid=p0001'), $this->admin);
        $this->assertNotNull($entry);
        $this->assertSame('Person p0001', $entry->first('cn'));
        $this->assertTrue($this->client->exists($this->dn('uid=p0001'), $this->admin));
        $this->assertNull($this->client->find($this->dn('uid=nope'), $this->admin));
        $this->assertFalse($this->client->exists($this->dn('uid=nope'), $this->admin));
    }

    public function testPagingVisitsEveryEntryOnce(): void
    {
        $expected = $this->populate(25);
        $pages = [];
        foreach ($this->client->pages($this->people()->paged(10), $this->admin) as $page) {
            $pages[] = $this->uids($page);
        }
        $this->assertSame([10, 10, 5], array_map('count', $pages));
        $all = array_merge(...$pages);
        $this->assertEqualsCanonicalizing($expected, $all);
        $this->assertSame($all, array_values(array_unique($all)));
    }

    public function testEntriesFlattensPages(): void
    {
        $expected = $this->populate(12);
        $this->assertEqualsCanonicalizing(
            $expected,
            $this->uids($this->client->entries($this->people()->paged(5), $this->admin)),
        );
    }

    public function testPageStateCountsTurnedPages(): void
    {
        $this->populate(12);
        $first = $this->client->search($this->people()->paged(5), $this->admin);
        $this->assertTrue($first->hasMorePages());
        $this->assertSame(0, $first->query->page->pagesTurned);
        $second = $this->client->search($first->nextPageQuery(), $this->admin);
        $this->assertSame(1, $second->query->page->pagesTurned);
        $third = $this->client->search($second->nextPageQuery(), $this->admin);
        $this->assertCount(2, $third);
        $this->assertFalse($third->hasMorePages());
        $this->assertNull($third->nextPageQuery());
    }

    public function testPagingResumesAfterTheConnectionIsLost(): void
    {
        $this->skipUnlessSorting();
        $expected = $this->populate(25);
        $query = $this->people()->sortBy('uid')->paged(10);

        $first = $this->client->search($query, $this->admin);
        $oldConnection = $this->client->connection()->id();
        $this->client->connection()->disconnect();

        $second = $this->client->search($first->nextPageQuery(), $this->admin);
        $this->assertNotSame($oldConnection, $this->client->connection()->id());
        $this->client->connection()->disconnect();
        $third = $this->client->search($second->nextPageQuery(), $this->admin);

        $this->assertSame($expected, [...$this->uids($first), ...$this->uids($second), ...$this->uids($third)]);
        $this->assertNull($third->nextPageQuery());
    }

    public function testRewoundQueryRestartsFromTheFirstPage(): void
    {
        $this->populate(12);
        $first = $this->client->search($this->people()->paged(5), $this->admin);
        $second = $this->client->search($first->nextPageQuery(), $this->admin);
        $again = $this->client->search($second->query->rewound(), $this->admin);
        $this->assertSame(0, $again->query->page->pagesTurned);
        $this->assertCount(5, $again);
    }

    public function testServerSideSortAscendingAndDescending(): void
    {
        $this->skipUnlessSorting();
        $expected = $this->populate(15);

        $asc = $this->client->search($this->people()->sortBy('uid'), $this->admin);
        $this->assertTrue($asc->isSorted());
        $this->assertSame($expected, $this->uids($asc));

        $desc = $this->client->search($this->people()->sortBy(LdapSortKey::desc('uid')), $this->admin);
        $this->assertSame(array_reverse($expected), $this->uids($desc));
    }

    public function testSortCombinedWithPaging(): void
    {
        $this->skipUnlessSorting();
        $expected = array_reverse($this->populate(23));
        $got = [];
        foreach ($this->client->pages($this->people()->sortBy('-uid')->paged(10), $this->admin) as $page) {
            $this->assertTrue($page->isSorted());
            $got = [...$got, ...$this->uids($page)];
        }
        $this->assertSame($expected, $got);
    }

    public function testSizeLimitIsAnErrorInStrictModeAndPartialWhenLenient(): void
    {
        $this->populate(10);
        $query = $this->people()->limit(3);

        try {
            $this->client->search($query, $this->admin);
            $this->fail('Strict mode must reject a truncated result');
        } catch (LdapStrictModeException $e) {
            $this->assertStringContainsString('size limit', $e->getMessage());
        }

        $partial = $this->newClient(strict: false)->search($query, $this->admin);
        $this->assertTrue($partial->sizeLimitExceeded);
        $this->assertCount(3, $partial);
    }

    public function testMissingBaseDependsOnStrictness(): void
    {
        $query = LdapQuery::in($this->dn('ou=missing'));
        $this->assertTrue($this->newClient(strict: false)->search($query, $this->admin)->isEmpty());
        $this->expectException(LdapNoSuchObjectException::class);
        $this->client->search($query, $this->admin);
    }
}
