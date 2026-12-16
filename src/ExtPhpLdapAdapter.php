<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use LDAP\Connection;
use LDAP\Result;

/**
 * {@see LdapAdapter} on top of PHP's ldap extension. Confine all php-ext-ldap
 * native vocabulary and error codes to this class.
 */
final class ExtPhpLdapAdapter implements LdapAdapter
{
    public function __construct()
    {
        if (!extension_loaded('ldap')) {
            throw new LdapException('The PHP ldap extension is not loaded');
        }
    }

    public function connect(LdapConnectionConfig $config, string $host): LdapHandle
    {
        $connection = @ldap_connect($config->uri($host));
        if ($connection === false) {
            throw new LdapConnectionException('Invalid LDAP URI ' . $config->uri($host));
        }
        $this->applyTlsOptions($config, $connection);
        ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, $config->protocolVersion);
        ldap_set_option($connection, LDAP_OPT_REFERRALS, $config->followReferrals ? 1 : 0);
        ldap_set_option(
            $connection,
            LDAP_OPT_NETWORK_TIMEOUT,
            $config->networkTimeout > 0 ? $config->networkTimeout : $config->connectTimeout,
        );
        if ($config->tls === TlsMode::StartTls && !@ldap_start_tls($connection)) {
            $message = ldap_error($connection);
            $code = ldap_errno($connection);
            @ldap_unbind($connection);
            throw new LdapConnectionException(
                'StartTLS failed for ' . $host . ': ' . $message,
                $code,
            );
        }

        return new ExtPhpLdapHandle(
            $connection,
            $host,
            $config->protocolVersion,
            $config->tls !== TlsMode::None,
        );
    }

    public function disconnect(LdapHandle $handle): void
    {
        @ldap_unbind($this->raw($handle));
    }

    public function bind(LdapHandle $handle, LdapBindContext $context): void
    {
        $connection = $this->raw($handle);
        $ok = match (true) {
            $context instanceof LdapPasswordBind => $context->isAnonymous()
                ? @ldap_bind($connection)
                : @ldap_bind($connection, (string) $context->dn, $context->secret()),
            $context instanceof LdapSaslBind => @ldap_sasl_bind(
                $connection,
                $context->dn === null ? null : (string) $context->dn,
                $context->password(),
                $context->mechanism,
                $context->realm,
                $context->authcId,
                $context->authzId,
                $context->properties,
            ),
            $context instanceof LdapCertificateBind => @ldap_sasl_bind(
                $connection,
                $context->dn === null ? null : (string) $context->dn,
                null,
                'EXTERNAL',
                null,
                null,
                $context->authzId,
            ),
            default => throw new LdapException('Unsupported bind context ' . $context::class),
        };
        if (!$ok) {
            $error = $this->error($connection, 'Bind as ' . $context . ' failed');
            throw $error instanceof LdapOperationException
                ? new LdapBindException($error->getMessage(), $error->resultCode, $error)
                : $error;
        }
    }

    public function search(LdapHandle $handle, LdapQuery $query): LdapSearchResult
    {
        $connection = $this->raw($handle);
        $controls = [];
        if ($query->pageSize !== null) {
            $controls[] = [
                'oid' => LDAP_CONTROL_PAGEDRESULTS,
                'iscritical' => true,
                'value' => ['size' => $query->pageSize, 'cookie' => $query->page->cookie],
            ];
        }
        if ($query->sort !== []) {
            $controls[] = [
                'oid' => LDAP_CONTROL_SORTREQUEST,
                'iscritical' => $query->sortCritical,
                'value' => array_map(
                    static fn(LdapSortKey $key): array => array_filter([
                        'attr' => $key->attribute,
                        'oid' => $key->matchingRule,
                        'reverse' => $key->descending,
                    ], static fn(mixed $v): bool => $v !== null),
                    $query->sort,
                ),
            ];
        }
        $function = match ($query->scope) {
            SearchScope::Base => 'ldap_read',
            SearchScope::OneLevel => 'ldap_list',
            SearchScope::Subtree => 'ldap_search',
        };
        $result = @$function(
            $connection,
            (string) $query->base,
            (string) $query->filter,
            $query->attributes,
            (int) $query->attributesOnly,
            $query->sizeLimit,
            $query->timeLimit,
            $this->deref($query->deref),
            $controls ?: null,
        );
        if ($result === false) {
            if (ldap_errno($connection) === LdapResultCode::SizeLimitExceeded->value) {
                return new LdapSearchResult($query, sizeLimitExceeded: true, connectionId: $handle->id());
            }
            throw $this->error($connection, 'Search in ' . $query->base . ' failed');
        }

        $code = 0;
        $message = '';
        $responseControls = [];
        $referrals = [];
        @ldap_parse_result($connection, $result, $code, $matchedDn, $message, $referrals, $responseControls);
        $sizeExceeded = $code === LdapResultCode::SizeLimitExceeded->value;
        if ($code !== 0 && !$sizeExceeded) {
            @ldap_free_result($result);
            throw LdapOperationException::fromCode($code, 'Search in ' . $query->base . ' failed: ' . $message);
        }

        $entries = $this->readEntries($connection, $result);
        $referrals = [...($referrals ?? []), ...$this->readReferences($connection, $result)];
        @ldap_free_result($result);

        $sortCode = isset($responseControls[LDAP_CONTROL_SORTRESPONSE])
            ? (int) ($responseControls[LDAP_CONTROL_SORTRESPONSE]['value']['errcode'] ?? 0)
            : null;
        $cookie = $responseControls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '';

        return new LdapSearchResult(
            query: $query,
            entries: $entries,
            referrals: array_values($referrals),
            nextCookie: (string) $cookie,
            sizeLimitExceeded: $sizeExceeded,
            sortResult: $sortCode,
            connectionId: $handle->id(),
        );
    }

    public function add(LdapHandle $handle, LdapAddRequest $request): void
    {
        $connection = $this->raw($handle);
        if (!@ldap_add($connection, (string) $request->dn, $request->attributes)) {
            throw $this->error($connection, 'Add ' . $request->dn . ' failed');
        }
    }

    public function modify(LdapHandle $handle, LdapModifyRequest $request): void
    {
        $connection = $this->raw($handle);
        $batch = [];
        foreach ($request->modifications as $modification) {
            $item = ['attrib' => $modification->attribute];
            if ($modification->operation === ModifyOperation::Delete && $modification->values === []) {
                $item['modtype'] = LDAP_MODIFY_BATCH_REMOVE_ALL;
            } else {
                $item['modtype'] = match ($modification->operation) {
                    ModifyOperation::Add => LDAP_MODIFY_BATCH_ADD,
                    ModifyOperation::Delete => LDAP_MODIFY_BATCH_REMOVE,
                    ModifyOperation::Replace => LDAP_MODIFY_BATCH_REPLACE,
                };
                $item['values'] = $modification->values;
            }
            $batch[] = $item;
        }
        if (!@ldap_modify_batch($connection, (string) $request->dn, $batch)) {
            throw $this->error($connection, 'Modify ' . $request->dn . ' failed');
        }
    }

    public function delete(LdapHandle $handle, LdapDeleteRequest $request): void
    {
        $connection = $this->raw($handle);
        if (!@ldap_delete($connection, (string) $request->dn)) {
            throw $this->error($connection, 'Delete ' . $request->dn . ' failed');
        }
    }

    /**
     * LDAP ModifyDN
     *
     * Moving an entry directly below the root (empty new parent) cannot be expressed
     * through ext-ldap.
     */
    public function modifyDn(LdapHandle $handle, LdapModifyDNRequest $request): void
    {
        $connection = $this->raw($handle);
        $ok = @ldap_rename(
            $connection,
            (string) $request->oldDn,
            $request->newRdn,
            $request->newParent === null ? null : (string) $request->newParent,
            $request->deleteOldRdn,
        );
        if (!$ok) {
            throw $this->error($connection, 'ModifyDN ' . $request->oldDn . ' failed');
        }
    }

    private function raw(LdapHandle $handle): Connection
    {
        if (!$handle instanceof ExtPhpLdapHandle) {
            throw new LdapException('Handle was not created by ' . self::class);
        }

        return $handle->connection;
    }

    private function error(Connection $connection, string $context): LdapException
    {
        $code = ldap_errno($connection);

        return LdapOperationException::fromCode($code, $context . ': ' . ldap_error($connection));
    }

    private function deref(DerefMode $mode): int
    {
        return match ($mode) {
            DerefMode::Never => LDAP_DEREF_NEVER,
            DerefMode::InSearching => LDAP_DEREF_SEARCHING,
            DerefMode::FindingBase => LDAP_DEREF_FINDING,
            DerefMode::Always => LDAP_DEREF_ALWAYS,
        };
    }

    private function applyTlsOptions(LdapConnectionConfig $config, Connection $connection): void
    {
        if ($config->tls === TlsMode::None) {
            return;
        }
        ldap_set_option(
            $connection,
            LDAP_OPT_X_TLS_REQUIRE_CERT,
            $config->tlsVerifyPeer ? LDAP_OPT_X_TLS_DEMAND : LDAP_OPT_X_TLS_NEVER,
        );
        if ($config->tlsCaFile !== null) {
            ldap_set_option($connection, LDAP_OPT_X_TLS_CACERTFILE, $config->tlsCaFile);
        }
        if ($config->tlsCertFile !== null) {
            ldap_set_option($connection, LDAP_OPT_X_TLS_CERTFILE, $config->tlsCertFile);
        }
        if ($config->tlsKeyFile !== null) {
            ldap_set_option($connection, LDAP_OPT_X_TLS_KEYFILE, $config->tlsKeyFile);
        }
    }

    /**
     * @return list<LdapEntry>
     */
    private function readEntries(Connection $connection, Result $result): array
    {
        $entries = [];
        for ($entry = ldap_first_entry($connection, $result); $entry !== false; $entry = ldap_next_entry($connection, $entry)) {
            $attributes = [];
            for (
                $name = ldap_first_attribute($connection, $entry);
                $name !== false;
                $name = ldap_next_attribute($connection, $entry)
            ) {
                $values = ldap_get_values_len($connection, $entry, $name);
                unset($values['count']);
                $attributes[$name] = $values === false ? [] : array_values($values);
            }
            $entries[] = new LdapEntry(LdapDn::fromString((string) ldap_get_dn($connection, $entry)), $attributes);
        }

        return $entries;
    }

    /**
     * @return list<string>
     */
    private function readReferences(Connection $connection, Result $result): array
    {
        $referrals = [];
        for ($ref = ldap_first_reference($connection, $result); $ref !== false; $ref = ldap_next_reference($connection, $ref)) {
            $urls = [];
            if (@ldap_parse_reference($connection, $ref, $urls)) {
                array_push($referrals, ...$urls);
            }
        }

        return $referrals;
    }
}
