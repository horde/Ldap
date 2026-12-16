<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

enum TlsMode: string
{
    case None = 'none';
    /** Upgrade a plain connection with the StartTLS extended operation. */
    case StartTls = 'starttls';
    /** TLS from the first byte (ldaps://). */
    case Ldaps = 'ldaps';
}
