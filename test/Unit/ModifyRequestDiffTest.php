<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 */

namespace Horde\Ldap\Test\Unit;

use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapModification;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\ModifyOperation;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(LdapModifyRequest::class)]
#[CoversClass(LdapModification::class)]
class ModifyRequestDiffTest extends TestCase
{
    private function entry(array $attributes): LdapEntry
    {
        return new LdapEntry(LdapDn::fromString('cn=test,dc=example,dc=com'), $attributes);
    }

    public function testCaseOnlyChangeIsIgnoredByDefault(): void
    {
        $current = $this->entry(['cn' => ['Foo']]);
        $desired = $this->entry(['cn' => ['foo']]);

        $request = LdapModifyRequest::fromDiff($current, $desired);

        $this->assertTrue(
            $request->isEmpty(),
            'A difference in letter case alone must not produce a modification by default',
        );
    }

    public function testCaseOnlyChangeProducesReplaceWhenCaseSensitive(): void
    {
        $current = $this->entry(['cn' => ['Foo']]);
        $desired = $this->entry(['cn' => ['foo']]);

        $request = LdapModifyRequest::fromDiff($current, $desired, caseSensitive: true);

        $this->assertCount(1, $request->modifications);
        $this->assertSame(ModifyOperation::Replace, $request->modifications[0]->operation);
        $this->assertSame(['foo'], $request->modifications[0]->values);
    }

    public function testGenuineValueChangeProducesReplaceInBothModes(): void
    {
        $current = $this->entry(['mail' => ['a@example.com']]);
        $desired = $this->entry(['mail' => ['b@example.com']]);

        foreach ([false, true] as $caseSensitive) {
            $request = LdapModifyRequest::fromDiff($current, $desired, caseSensitive: $caseSensitive);
            $this->assertCount(1, $request->modifications, 'caseSensitive=' . var_export($caseSensitive, true));
            $this->assertSame(ModifyOperation::Replace, $request->modifications[0]->operation);
        }
    }

    public function testCaseInsensitiveComparisonIsOrderIndependent(): void
    {
        $current = $this->entry(['member' => ['A', 'b']]);
        $desired = $this->entry(['member' => ['b', 'a']]);

        $this->assertTrue(LdapModifyRequest::fromDiff($current, $desired)->isEmpty());
    }

    public function testDifferingValueCountIsAlwaysAChange(): void
    {
        $current = $this->entry(['member' => ['a']]);
        $desired = $this->entry(['member' => ['a', 'A']]);

        // Case-insensitively the desired set collapses to {a}, but it still has
        // two values where the current has one: the counts differ, so this is a
        // real modification.
        $this->assertFalse(LdapModifyRequest::fromDiff($current, $desired)->isEmpty());
    }

    public function testAddedAttributeProducesReplace(): void
    {
        $current = $this->entry([]);
        $desired = $this->entry(['description' => ['hello']]);

        $request = LdapModifyRequest::fromDiff($current, $desired);
        $this->assertCount(1, $request->modifications);
        $this->assertSame(ModifyOperation::Replace, $request->modifications[0]->operation);
    }

    public function testEmptyDesiredValueDeletesExistingAttribute(): void
    {
        $current = $this->entry(['description' => ['hello']]);
        $desired = $this->entry(['description' => []]);

        $request = LdapModifyRequest::fromDiff($current, $desired);
        $this->assertCount(1, $request->modifications);
        $this->assertSame(ModifyOperation::Delete, $request->modifications[0]->operation);
    }

    public function testDeleteMissingRemovesUnmentionedAttributesButNotObjectClass(): void
    {
        $current = $this->entry([
            'objectClass' => ['top', 'person'],
            'cn' => ['test'],
            'description' => ['stale'],
        ]);
        $desired = $this->entry(['cn' => ['test']]);

        $request = LdapModifyRequest::fromDiff($current, $desired, deleteMissing: true);

        $deleted = array_values(array_filter(
            $request->modifications,
            static fn(LdapModification $m): bool => $m->operation === ModifyOperation::Delete,
        ));
        $this->assertCount(1, $deleted);
        $this->assertSame('description', $deleted[0]->attribute);
    }
}
