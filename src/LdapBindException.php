<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * A bind was rejected.
 *
 * i.e. bad credentials, unsupported mechanism, ...
 */
class LdapBindException extends LdapOperationException {}
