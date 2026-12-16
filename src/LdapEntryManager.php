<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * The write side of the client.
 *
 * Implements primitive, single-entry operations (add, modify, delete, modifyDn) and the add-or-modify upsert.
 *
 * A recursive delete reads the subtree (via {@see LdapReader}) to remove
 * children leaves-first.
 *
 * Add with validation reads the server schema (via
 * {@see LdapSchemaProvider}).
 */
final class LdapEntryManager implements LdapWriter
{
    public function __construct(
        private readonly LdapConnection $connection,
        private readonly LdapClientOptions $options,
        private readonly LdapReader $reader,
        private readonly LdapSchemaProvider $schemas,
    ) {}

    /**
     * Adds an entry.
     *
     * In strict mode the entry must have an objectClass. If schema validation
     * is enabled (options, or $validateSchema for this call) the entry is also
     * checked against the server schema ({@see LdapSchema::violations()}) and
     * rejected with all problems listed. Validation applies in strict mode
     * only and costs one cached schema read.
     */
    public function add(LdapEntryModel $model, LdapBindContext $bind, ?bool $validateSchema = null): void
    {
        $request = new LdapAddRequest($model);
        if ($this->options->strict && !$request->hasObjectClass()) {
            throw new LdapStrictModeException('Entry ' . $request->dn . ' has no objectClass');
        }
        if ($this->options->strict && ($validateSchema ?? $this->options->validateSchema)) {
            $problems = $this->schemas->schema($bind)->violations($model);
            if ($problems !== []) {
                throw new LdapStrictModeException(
                    'Entry ' . $request->dn . ' violates the schema: ' . implode('; ', $problems),
                );
            }
        }
        $this->connection->execute(
            $bind,
            static fn(LdapAdapter $adapter, LdapHandle $handle) => $adapter->add($handle, $request),
        );
    }

    /**
     * Adds the entry. If the add fails, modifies the existing one.
     * Throws only if both fail.
     * Lost connections are retried by the connection object.
     */
    public function addOrModify(LdapAddOrModify $request, LdapBindContext $bind): void
    {
        try {
            $this->add($request->model, $bind);

            return;
        } catch (LdapConnectionException $e) {
            throw $e;
        } catch (LdapAlreadyExistsException $addError) {
            $modify = $request->modifyRequest();
            if ($modify->isEmpty()) {
                throw $addError;
            }
            try {
                $this->modify($modify, $bind);
            } catch (LdapException $modifyError) {
                throw new LdapException(
                    'Add failed (' . $addError->getMessage() . ') and modify failed (' . $modifyError->getMessage() . ')',
                    $modifyError->getCode(),
                    $addError,
                );
            }
        }
    }

    public function modify(LdapModifyRequest $request, LdapBindContext $bind): void
    {
        if ($request->isEmpty()) {
            if ($this->options->strict) {
                throw new LdapStrictModeException('Empty modify request for ' . $request->dn);
            }

            return;
        }
        $this->connection->execute(
            $bind,
            static fn(LdapAdapter $adapter, LdapHandle $handle) => $adapter->modify($handle, $request),
        );
    }

    public function delete(LdapDeleteRequest $request, LdapBindContext $bind): void
    {
        try {
            if ($request->recursive) {
                $this->deleteTree($request->dn, $bind);

                return;
            }
            $this->connection->execute(
                $bind,
                static fn(LdapAdapter $adapter, LdapHandle $handle) => $adapter->delete($handle, $request),
            );
        } catch (LdapNoSuchObjectException $e) {
            if ($this->options->strict) {
                throw $e;
            }
        }
    }

    public function modifyDn(LdapModifyDNRequest $request, LdapBindContext $bind): void
    {
        $this->connection->execute(
            $bind,
            static fn(LdapAdapter $adapter, LdapHandle $handle) => $adapter->modifyDn($handle, $request),
        );
    }

    private function deleteTree(LdapDn $dn, LdapBindContext $bind): void
    {
        $children = LdapQuery::in($dn)->scope(SearchScope::OneLevel)->select('1.1')->paged(500);
        $dns = [];
        foreach ($this->reader->entries($children, $bind) as $child) {
            $dns[] = $child->dn();
        }
        foreach ($dns as $childDn) {
            $this->deleteTree($childDn, $bind);
        }
        $request = new LdapDeleteRequest($dn);
        $this->connection->execute(
            $bind,
            static fn(LdapAdapter $adapter, LdapHandle $handle) => $adapter->delete($handle, $request),
        );
    }
}
