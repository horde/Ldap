<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Multi entry operations. {@see LdapPartialOperationException}.
 */
interface LdapDirectoryManager
{
    /**
     * Copies an entry to a new DN.
     *
     * @return LdapDn|null The new DN. Null if the source does not exist and
     *     the client is lenient.
     * @throws LdapPartialOperationException if the copy fails after at least
     *     one entry was written.
     */
    public function copy(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $target,
        LdapBindContext $bind,
        bool $recursive = false,
    ): ?LdapDn;

    /**
     * Moves an entry using ModifyDN.
     * Depending on policy may attempt a client-side copy&delete if server-side move fails.
     *
     * @param NonAtomicMovePolicy|null $policy Override the default for this call.
     * @throws LdapPartialOperationException if an emulated move fails part-way.
     */
    public function move(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $newParent,
        LdapBindContext $bind,
        ?string $newRdn = null,
        bool $deleteOldRdn = true,
        bool $recursive = false,
        ?NonAtomicMovePolicy $policy = null,
    ): LdapDn;

    /**
     * Applies LDIF records in order. Stops at the first failure.
     *
     * @param iterable<LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest> $records
     * @return int Number of applied records.
     * @throws LdapPartialOperationException if a record fails after at least
     *     one was applied.
     */
    public function import(iterable $records, LdapBindContext $bind): int;
}
