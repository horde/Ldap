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
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapQueryRunner;
use Horde\Ldap\LdapReader;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Exercises the read collaborator directly (not through the facade) so its
 * strict-mode and paging behaviour is covered independently of LdapClient.
 */
#[CoversClass(LdapQueryRunner::class)]
#[CoversClass(LdapClientOptions::class)]
class LdapQueryRunnerTest extends TestCase
{
    private FakeLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FakeLdapAdapter(array_map(
            FakeLdapAdapter::entry(...),
            ['a', 'b', 'c', 'd', 'e'],
        ));
    }

    private function runner(bool $strict = true): LdapQueryRunner
    {
        return new LdapQueryRunner(
            new LdapConnection($this->adapter, new LdapConnectionConfig('ldap.test')),
            new LdapClientOptions(strict: $strict),
        );
    }

    public function testImplementsReader(): void
    {
        $this->assertInstanceOf(LdapReader::class, $this->runner());
    }

    public function testEntriesIteratesAllPages(): void
    {
        $query = LdapQuery::in('dc=example,dc=com')->paged(2);
        $uids = [];
        foreach ($this->runner()->entries($query, LdapPasswordBind::anonymous()) as $entry) {
            $uids[] = $entry->first('uid');
        }
        $this->assertSame(['a', 'b', 'c', 'd', 'e'], $uids);
    }

    public function testPagesExposesResumableCursor(): void
    {
        $runner = $this->runner();
        $bind = LdapPasswordBind::anonymous();
        $first = null;
        foreach ($runner->pages(LdapQuery::in('dc=example,dc=com')->paged(2), $bind) as $page) {
            $first = $page;
            break;
        }
        $this->assertNotNull($first);
        $this->assertNotNull($first->nextPageQuery(), 'First page must carry a resumable cursor');
    }

    public function testReconnectReplaysTurnedPages(): void
    {
        $runner = $this->runner();
        $bind = LdapPasswordBind::anonymous();
        $first = $runner->search(LdapQuery::in('dc=example,dc=com')->paged(2), $bind);
        $second = $runner->search($first->nextPageQuery(), $bind);

        // Drop the connection, then resume: The runner must replay the turned
        // pages on the new handle and still return the correct next slice.
        $this->adapter->failSearches = 1;
        $third = $runner->search($second->nextPageQuery(), $bind);
        $this->assertSame(
            ['e'],
            array_map(static fn($e) => $e->first('uid'), $third->entries),
        );
    }

    public function testFindReturnsNullForMissingEntry(): void
    {
        $this->adapter->byBase = ['uid=none,dc=e' => []];
        $this->assertNull($this->runner()->find('uid=none,dc=e', LdapPasswordBind::anonymous()));
    }

    public function testExistsUsesCheapAttributeSelection(): void
    {
        $this->adapter->byBase = [
            'uid=a,dc=example,dc=com' => [FakeLdapAdapter::entry('a')],
        ];
        $this->assertTrue($this->runner()->exists('uid=a,dc=example,dc=com', LdapPasswordBind::anonymous()));
    }
}
