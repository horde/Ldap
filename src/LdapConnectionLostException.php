<?php

declare(strict_types=1);

namespace Horde\Ldap;

/**
 * An established connection dropped.
 * Server-side state (bind, paging cookies) is gone.
 * The operation may be retried on a fresh connection.
 */
class LdapConnectionLostException extends LdapConnectionException {}
