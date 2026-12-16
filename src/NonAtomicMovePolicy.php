<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Decide what {@see LdapClient::move()} does when the server refuses an atomic
 * server-side ModifyDN of a subtree (result code NotAllowedOnNonLeaf or
 * UnwillingToPerform).
 *
 * The move is always attempted server-side first. This policy only governs what happens on refusal.
 */
enum NonAtomicMovePolicy: string
{
    /**
     * Propagate the server's refusal as an exception. The directory is left
     * untouched. This is the default: A non-atomic move is opt-in.
     */
    case Refuse = 'refuse';

    /**
     * Emulate the move client-side by copying the subtree to the target and
     * then deleting the original. This is NOT atomic: A failure part-way can
     * leave a partial copy at the target and the original in place or only partially removed.
     */
    case ClientSideCopyDelete = 'client-side-copy-delete';
}
