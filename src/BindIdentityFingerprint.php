<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Derives a truncated SHA-256 fingerprint of bind credentials for use in a
 * bind context's identity string ({@see LdapBindContext}).
 *
 * The identity decides whether {@see LdapConnection} may reuse an existing
 * bind. Without a credential component, two binds for the same DN but different
 * passwords (or SASL properties) would share an identity, and a stale bind
 * would be reused instead of rebinding.
 */
trait BindIdentityFingerprint
{
    /**
     * Fingerprint over the given credential material.
     */
    private static function fingerprint(?string ...$material): string
    {
        $canonical = '';
        foreach ($material as $part) {
            $canonical .= $part === null ? "\x00-\x00" : strlen($part) . ':' . $part . ';';
        }

        return substr(hash('sha256', $canonical), 0, 12);
    }
}
