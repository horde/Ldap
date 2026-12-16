<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Opaque reference to one transport level connection.
 *
 * The raw resource (e.g. \LDAP\Connection) lives only inside the adapter
 * implementation that created the handle.
 */
interface LdapHandle
{
    /** Unique per transport level connection. Used to match paging cookies. */
    public function id(): string;

    public function host(): string;

    public function protocolVersion(): int;

    public function isTlsActive(): bool;
}
