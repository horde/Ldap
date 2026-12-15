<?php

declare(strict_types=1);

namespace Horde\Ldap;

/**
 * Alias dereferencing policy as of RFC 4511 / 4.5.1.3.
 */
enum DerefMode: string
{
    case Never = 'never';
    case InSearching = 'searching';
    case FindingBase = 'finding';
    case Always = 'always';
}
