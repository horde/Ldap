<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Throwable;

/**
 * A non-atomic, multi-entry operation ({@see LdapClient::copy()} recursively,
 * or a {@see NonAtomicMovePolicy::ClientSideCopyDelete} move) failed part-way.
 *
 * The directory is now in an intermediate state. This exception reports what
 * was already applied so the caller can compensate or resume.
 */
class LdapPartialOperationException extends LdapException
{
    /**
     * @param list<LdapDn> $completed Entries successfully written at the target
     *     before the failure in the order they were applied.
     * @param bool $sourceRemoved Whether the original entry/subtree had already
     *     been (fully) removed when the failure occurred.
     *     False means the source is still present (data may now exist at both
     *     locations or only the partial copy). True means the source is gone.
     */
    public function __construct(
        string $message,
        private readonly array $completed = [],
        private readonly bool $sourceRemoved = false,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, $previous?->getCode() ?? 0, $previous);
    }

    /**
     * Entries written at the target before the failure in application order.
     *
     * @return list<LdapDn>
     */
    public function completed(): array
    {
        return $this->completed;
    }

    /**
     * True if the source had already been removed when the operation failed.
     */
    public function sourceRemoved(): bool
    {
        return $this->sourceRemoved;
    }
}
