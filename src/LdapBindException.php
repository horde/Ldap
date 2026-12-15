<?php

declare(strict_types=1);

namespace Horde\Ldap;

/**
 * A bind was rejected.
 *
 * i.e. bad credentials, unsupported mechanism, ...
 */
class LdapBindException extends LdapOperationException {}
