<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * An established connection dropped.
 * Server-side state (bind, paging cookies) is gone.
 * The operation may be retried on a fresh connection.
 */
class LdapConnectionLostException extends LdapConnectionException {}
