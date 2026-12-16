<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * Multi Entry operations
 *
 * subtree copy
 * subtree move (with the optional non-atomic fallback)
 * LDIF import
 *
 * These span subtrees or record streams, read ({@see LdapReader}) as well as write ({@see LdapWriter})
 *
 * As they are not atomic they can fail halfway through, leaving a mess.
 */
final class LdapDirectory implements LdapDirectoryManager
{
    public function __construct(
        private readonly LdapClientOptions $options,
        private readonly LdapReader $reader,
        private readonly LdapWriter $writer,
    ) {}

    /**
     * Copies an entry and optionally its whole subtree to a new DN by
     * reading it and adding the copy.
     *
     * Not atomic: A failure leaves the already copied parts in place.
     *
     * Attributes named in the new RDN are set to the new RDN value, replacing
     * a previous RDN value of the same attribute.
     *
     * @return LdapDn|null The new DN or null if the source does not exist and
     *     the client is in lenient mode.
     * @throws LdapNoSuchObjectException in strict mode if the source is missing.
     * @throws InvalidArgumentException if the target equals the source or
     *     lies below it for a recursive copy.
     * @throws LdapPartialOperationException if the copy fails after at least one
     *     entry was written. {@see LdapPartialOperationException::completed()}
     *     A failure on the first entry is thrown as the underlying error.
     */
    public function copy(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $target,
        LdapBindContext $bind,
        bool $recursive = false,
    ): ?LdapDn {
        $sourceDn = $source instanceof LdapEntry ? $source->dn() : self::dn($source);
        $targetDn = self::dn($target);
        if ($targetDn->isEmpty() || $targetDn->equals($sourceDn) || ($recursive && $targetDn->isDescendantOf($sourceDn))) {
            throw new InvalidArgumentException('Invalid copy target ' . $targetDn . ' for ' . $sourceDn);
        }
        $entry = $source instanceof LdapEntry ? $source : $this->reader->find($sourceDn, $bind);
        if ($entry === null) {
            if ($this->options->strict) {
                throw new LdapNoSuchObjectException('Cannot copy missing entry ' . $sourceDn, LdapResultCode::NoSuchObject->value);
            }

            return null;
        }

        $completed = [];
        try {
            $this->copyInto($entry, $targetDn, $bind, $recursive, $completed);
        } catch (LdapException $e) {
            if ($e instanceof LdapPartialOperationException || $completed === []) {
                throw $e;
            }
            throw new LdapPartialOperationException(
                'Copy of ' . $sourceDn . ' to ' . $targetDn . ' failed after '
                    . count($completed) . ' entr' . (count($completed) === 1 ? 'y' : 'ies')
                    . ': ' . $e->getMessage(),
                $completed,
                previous: $e,
            );
        }

        return $targetDn;
    }

    /**
     * Recursively adds $entry at $targetDn and its children
     * below it.
     *
     * @param list<LdapDn> $completed
     */
    private function copyInto(
        LdapEntry $entry,
        LdapDn $targetDn,
        LdapBindContext $bind,
        bool $recursive,
        array &$completed,
    ): void {
        $children = [];
        if ($recursive) {
            $query = LdapQuery::in($entry->dn())->scope(SearchScope::OneLevel)->paged(500);
            foreach ($this->reader->entries($query, $bind) as $child) {
                $children[] = $child;
            }
        }

        $this->writer->add(self::rebased($entry, $targetDn), $bind);
        $completed[] = $targetDn;
        foreach ($children as $child) {
            $this->copyInto($child, $targetDn->child($child->dn()->rdn()), $bind, true, $completed);
        }
    }

    /**
     * Moves an entry below a new parent.
     *
     * Optionally renames it. Returns the new DN.
     *
     * The move is always attempted as a single server-side ModifyDN. Many
     * servers refuse ModifyDN for entries with children or across naming
     * contexts. This returns NotAllowedOnNonLeaf or UnwillingToPerform.
     *
     * Depending on $policy:
     *
     * - {@see NonAtomicMovePolicy::Refuse} (default): the refusal is rethrown
     *   and the directory is left untouched.
     * - {@see NonAtomicMovePolicy::ClientSideCopyDelete}:
     *   The subtree is copied to the target and the original deleted. This is
     *   NOT atomic (see {@see copy()})
     *
     * @param string|null $newRdn New RDN (already escaped). Null keeps the current one.
     * @param NonAtomicMovePolicy|null $policy Override the default for this
     *     call. Null uses the default from the options.
     * @throws LdapStrictModeException in strict mode when source and target are identical.
     * @throws InvalidArgumentException when moving an entry below itself.
     * @throws LdapOperationException when the server refuses the move and the
     *     effective policy is {@see NonAtomicMovePolicy::Refuse}.
     * @throws LdapPartialOperationException when an emulated (copy+delete) move
     *     fails part-way
     */
    public function move(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $newParent,
        LdapBindContext $bind,
        ?string $newRdn = null,
        bool $deleteOldRdn = true,
        bool $recursive = false,
        ?NonAtomicMovePolicy $policy = null,
    ): LdapDn {
        $old = $source instanceof LdapEntry ? $source->dn() : self::dn($source);
        $new = self::dn($newParent)->child($newRdn ?? $old->rdn());
        if ($new->equals($old)) {
            if ($this->options->strict) {
                throw new LdapStrictModeException('Nothing to move: ' . $old . ' is already there');
            }

            return $old;
        }
        if ($new->isDescendantOf($old)) {
            throw new InvalidArgumentException('Cannot move ' . $old . ' below itself');
        }
        $policy ??= $this->options->movePolicy;
        try {
            $this->writer->modifyDn(new LdapModifyDNRequest($old, $new, $deleteOldRdn), $bind);
        } catch (LdapOperationException $e) {
            $refused = [LdapResultCode::NotAllowedOnNonLeaf->value, LdapResultCode::UnwillingToPerform->value];
            $canEmulate = $recursive
                && $policy === NonAtomicMovePolicy::ClientSideCopyDelete
                && in_array($e->resultCode, $refused, true);
            if (!$canEmulate) {
                throw $e;
            }
            // Emulated move: Copy the subtree, then delete the original recursively
            $this->copy($old, $new, $bind, recursive: true);
            // Copy succeeded: The subtree now exists at $new. Deleting the
            // original is the second step. If it fails the entry
            // is present at BOTH DNs and the caller must resolve the duplicate.
            try {
                $this->writer->delete(new LdapDeleteRequest($old, recursive: true), $bind);
            } catch (LdapException $deleteError) {
                throw new LdapPartialOperationException(
                    'Move of ' . $old . ' to ' . $new . ' copied the subtree but could not '
                        . 'delete the original (' . $deleteError->getMessage() . '); the entry now '
                        . 'exists at both ' . $old . ' and ' . $new,
                    [$new],
                    sourceRemoved: false,
                    previous: $deleteError,
                );
            }
        }

        return $new;
    }

    /**
     * Applies LDIF records (see {@see LdifReader}) in order:
     *
     * Content records are added.
     * Change records are executed with their own operation.
     * Stops at the first failure.
     *
     * Like a recursive {@see copy()}, this is not atomic. {@see LdapPartialOperationException}
     *
     * @param iterable<LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest> $records
     * @return int Number of applied records.
     * @throws LdapPartialOperationException if a record fails after at least one
     *     was applied.
     */
    public function import(iterable $records, LdapBindContext $bind): int
    {
        /** @var list<LdapDn> $applied */
        $applied = [];
        foreach ($records as $record) {
            try {
                match (true) {
                    $record instanceof LdapEntry => $this->writer->add($record, $bind),
                    $record instanceof LdapAddRequest => $this->writer->add($record->entry(), $bind),
                    $record instanceof LdapModifyRequest => $this->writer->modify($record, $bind),
                    $record instanceof LdapDeleteRequest => $this->writer->delete($record, $bind),
                    $record instanceof LdapModifyDNRequest => $this->writer->modifyDn($record, $bind),
                };
            } catch (LdapException $e) {
                if ($applied === []) {
                    throw $e;
                }
                throw new LdapPartialOperationException(
                    'LDIF import stopped at ' . self::recordDn($record) . ' after '
                        . count($applied) . ' record(s): ' . $e->getMessage(),
                    $applied,
                    previous: $e,
                );
            }
            $applied[] = self::recordDn($record);
        }

        return count($applied);
    }

    private static function dn(LdapDn|string $dn): LdapDn
    {
        return $dn instanceof LdapDn ? $dn : LdapDn::fromString($dn);
    }

    /**
     * The entry relocated to $target with RDN attributes adjusted.
     */
    private static function rebased(LdapEntry $entry, LdapDn $target): LdapEntry
    {
        $old = array_change_key_case($entry->dn()->rdnAttributes(), CASE_LOWER);
        $copy = new LdapEntry($target, $entry->attributes());
        foreach ($target->rdnAttributes() as $type => $value) {
            $values = $copy->values($type);
            $oldValue = $old[strtolower($type)] ?? null;
            if ($oldValue !== null) {
                $values = array_values(array_filter($values, static fn(string $v): bool => strcasecmp($v, $oldValue) !== 0));
            }
            if (!in_array($value, $values, true)) {
                $values[] = $value;
            }
            $copy = $copy->withAttribute($type, ...$values);
        }

        return $copy;
    }

    private static function recordDn(
        LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest $record,
    ): LdapDn {
        return match (true) {
            $record instanceof LdapEntry => $record->dn(),
            $record instanceof LdapAddRequest => $record->dn,
            $record instanceof LdapModifyRequest => $record->dn,
            $record instanceof LdapDeleteRequest => $record->dn,
            $record instanceof LdapModifyDNRequest => $record->oldDn,
        };
    }
}
