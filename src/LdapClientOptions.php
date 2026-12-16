<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Client options shared by the {@see LdapClient} facade and its collaborators
 *
 * - $strict: Raise exceptions on questionable situations instead of yielding empty or partial results.
 * - $validateSchema: In strict mode validates entries to be added against the server schema
 * - $movePolicy: Fallback create-and-delete or fail when the server refuses
 *   a server-side ModifyDN (see {@see NonAtomicMovePolicy}).
 */
final readonly class LdapClientOptions
{
    public function __construct(
        public bool $strict = true,
        public bool $validateSchema = false,
        public NonAtomicMovePolicy $movePolicy = NonAtomicMovePolicy::Refuse,
    ) {}

    public function withStrict(bool $strict): self
    {
        return new self($strict, $this->validateSchema, $this->movePolicy);
    }

    public function withValidateSchema(bool $validateSchema): self
    {
        return new self($this->strict, $validateSchema, $this->movePolicy);
    }

    public function withMovePolicy(NonAtomicMovePolicy $movePolicy): self
    {
        return new self($this->strict, $this->validateSchema, $movePolicy);
    }
}
