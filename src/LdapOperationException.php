<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Throwable;

/**
 * The server answered an operation with an unsuccess result code.
 */
class LdapOperationException extends LdapException
{
    public function __construct(
        string $message,
        public readonly int $resultCode,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, $resultCode, $previous);
    }

    /**
     * Creates the most specific exception for a result code.
     *
     * Transport failures are reported as {@see LdapConnectionLostException}
     * rather than operation errors.
     */
    public static function fromCode(int $code, string $message, ?Throwable $previous = null): LdapException
    {
        $known = LdapResultCode::tryFrom($code);

        return match (true) {
            $known?->isConnectionFailure() => new LdapConnectionLostException($message, $code, $previous),
            $known === LdapResultCode::NoSuchObject => new LdapNoSuchObjectException($message, $code, $previous),
            $known === LdapResultCode::EntryAlreadyExists => new LdapAlreadyExistsException($message, $code, $previous),
            default => new self($message, $code, $previous),
        };
    }

    public function result(): ?LdapResultCode
    {
        return LdapResultCode::tryFrom($this->resultCode);
    }
}
