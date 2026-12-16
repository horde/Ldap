<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Object class kind (RFC 4512 section 4.1.1).
 */
enum ObjectClassKind: string
{
    case Abstract = 'abstract';
    case Structural = 'structural';
    case Auxiliary = 'auxiliary';
}
