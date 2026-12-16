<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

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
