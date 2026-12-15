<?php

declare(strict_types=1);

namespace Horde\Ldap;

/**
 * Modification operation as defined by RFC 4511 section 4.6.
 *
 * Delete without values removes the whole attribute.
 */
enum ModifyOperation: string
{
    case Add = 'add';
    case Delete = 'delete';
    case Replace = 'replace';
}
