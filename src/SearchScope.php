<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Search scope as defined by RFC 4511 section 4.5.1.
 */
enum SearchScope: string
{
    case Base = 'base';
    case OneLevel = 'one';
    case Subtree = 'sub';
}
