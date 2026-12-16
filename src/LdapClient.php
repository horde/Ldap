<?php

declare(strict_types=1);

/**
 * Copyright 2003-2026 Tarjej Huse, Jan Wagner, Del Elson, Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use Generator;

/**
 * Operational facade.
 *
 * Connects implicitly. Every operation carries its own bind context.
 *
 * The connection rebinds when the identity differs.
 *
 * Every operation is delegated to a focused collaborator:
 * {@see LdapReader} ({@see LdapQueryRunner}), {@see LdapWriter}
 * ({@see LdapEntryManager}).
 *
 *  Multi-entry operations go through an
 * {@see LdapDirectoryManager} ({@see LdapDirectory})
 *
 * Server metadata is handled by
 * {@see LdapSchemaProvider} ({@see LdapSchemaRepository}).
 *
 * In strict mode, questionable situations such as missing base object, truncated
 * results, deleting or modifying nothing or adding without objectClass raise
 * exceptions. In lenient mode they yield empty or partial results.
 */
final class LdapClient implements LdapReader, LdapWriter, LdapDirectoryManager, LdapSchemaProvider
{
    public function __construct(
        private readonly LdapConnection $connection,
        private readonly LdapClientOptions $options,
        private readonly LdapReader $reader,
        private readonly LdapSchemaProvider $schemas,
        private readonly LdapWriter $writer,
        private readonly LdapDirectoryManager $directory,
    ) {}

    /**
     * Builds a client and its collaborators over a connection.
     */
    public static function over(LdapConnection $connection, ?LdapClientOptions $options = null): self
    {
        $options ??= new LdapClientOptions();
        $reader = new LdapQueryRunner($connection, $options);
        $schemas = new LdapSchemaRepository($connection, $reader, $options);
        $writer = new LdapEntryManager($connection, $options, $reader, $schemas);
        $directory = new LdapDirectory($options, $reader, $writer);

        return new self($connection, $options, $reader, $schemas, $writer, $directory);
    }

    public function connection(): LdapConnection
    {
        return $this->connection;
    }

    /*
     * Expose the partial interfaces the client is built from.
     * Prefer injecting the role interface directly into consumers.
     */

    public function options(): LdapClientOptions
    {
        return $this->options;
    }

    public function queries(): LdapReader
    {
        return $this->reader;
    }

    public function entryManager(): LdapWriter
    {
        return $this->writer;
    }

    public function directory(): LdapDirectoryManager
    {
        return $this->directory;
    }

    public function schemas(): LdapSchemaProvider
    {
        return $this->schemas;
    }

    public function isStrict(): bool
    {
        return $this->options->strict;
    }

    public function search(LdapQuery $query, LdapBindContext $bind): LdapSearchResult
    {
        return $this->reader->search($query, $bind);
    }

    /**
     * @return Generator<int, LdapSearchResult>
     */
    public function pages(LdapQuery $query, LdapBindContext $bind): Generator
    {
        return $this->reader->pages($query, $bind);
    }

    /**
     * @return Generator<int, LdapEntry>
     */
    public function entries(LdapQuery $query, LdapBindContext $bind): Generator
    {
        return $this->reader->entries($query, $bind);
    }

    /**
     * @param list<string> $attributes
     */
    public function find(LdapDn|string $dn, LdapBindContext $bind, array $attributes = []): ?LdapEntry
    {
        return $this->reader->find($dn, $bind, $attributes);
    }

    public function exists(LdapDn|string $dn, LdapBindContext $bind): bool
    {
        return $this->reader->exists($dn, $bind);
    }

    public function rootDse(LdapBindContext $bind, bool $refresh = false): LdapRootDse
    {
        return $this->schemas->rootDse($bind, $refresh);
    }

    public function schema(LdapBindContext $bind, bool $refresh = false): LdapSchema
    {
        return $this->schemas->schema($bind, $refresh);
    }

    public function reset(): void
    {
        $this->schemas->reset();
    }

    /**
     * Adds an entry.
     *
     * In strict mode the entry must have an objectClass. If schema validation
     * is enabled, the entry is also checked against the server schema ({@see LdapSchema::violations()})
     * and rejected with all problems listed. Validation applies in strict mode
     * only and costs one cached schema read.
     */
    public function add(LdapEntryModel $model, LdapBindContext $bind, ?bool $validateSchema = null): void
    {
        $this->writer->add($model, $bind, $validateSchema);
    }

    public function copy(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $target,
        LdapBindContext $bind,
        bool $recursive = false,
    ): ?LdapDn {
        return $this->directory->copy($source, $target, $bind, $recursive);
    }

    public function move(
        LdapDn|LdapEntry|string $source,
        LdapDn|string $newParent,
        LdapBindContext $bind,
        ?string $newRdn = null,
        bool $deleteOldRdn = true,
        bool $recursive = false,
        ?NonAtomicMovePolicy $policy = null,
    ): LdapDn {
        return $this->directory->move($source, $newParent, $bind, $newRdn, $deleteOldRdn, $recursive, $policy);
    }

    /**
     * @param iterable<LdapEntry|LdapAddRequest|LdapModifyRequest|LdapDeleteRequest|LdapModifyDNRequest> $records
     * @return int Number of applied records.
     */
    public function import(iterable $records, LdapBindContext $bind): int
    {
        return $this->directory->import($records, $bind);
    }

    public function addOrModify(LdapAddOrModify $request, LdapBindContext $bind): void
    {
        $this->writer->addOrModify($request, $bind);
    }

    public function modify(LdapModifyRequest $request, LdapBindContext $bind): void
    {
        $this->writer->modify($request, $bind);
    }

    public function delete(LdapDeleteRequest $request, LdapBindContext $bind): void
    {
        $this->writer->delete($request, $bind);
    }

    public function modifyDn(LdapModifyDNRequest $request, LdapBindContext $bind): void
    {
        $this->writer->modifyDn($request, $bind);
    }
}
