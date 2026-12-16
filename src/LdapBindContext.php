<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Stringable;

/**
 * Credentials and mechanism for one bind.
 *
 * These are delivered with each operation.
 *
 * - {@see __toString()} is the human-readable display name (normally the bind
 *   DN). It is what appears in error messages and logs.
 * - {@see identity()} is the key {@see LdapConnection} uses to decide whether
 *   it is already bound as this context. It extends the display name with a
 *   short, non-reversible fingerprint of the credential (see
 *   {@see BindIdentityFingerprint})
 *
 * identity() is also safe to log.
 */
interface LdapBindContext extends Stringable
{
    /**
     * Credential aware identity for bind caching. Equal identities mean "the
     * same bind". A change in any credential material changes the identity.
     */
    public function identity(): string;
}
