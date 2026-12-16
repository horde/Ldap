<?php

declare(strict_types=1);

/**
 * Copyright 2009-2026 Jan Wagner, Benedikt Hallinger
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

/**
 * Immutable snapshot of a directory's subschema (RFC 4512 section 4).
 *
 * Names are matched case-insensitively and every element can also be found
 * by OID.
 */
final readonly class LdapSchema
{
    /** @var array<string, LdapAttributeType> lowercase name/oid => type */
    private array $attributeIndex;

    /** @var array<string, LdapObjectClass> */
    private array $classIndex;

    /**
     * @param list<LdapAttributeType> $attributeTypes
     * @param list<LdapObjectClass> $objectClasses
     * @param list<LdapSchemaDefinition> $matchingRules
     * @param list<LdapSchemaDefinition> $syntaxes
     */
    public function __construct(
        public array $attributeTypes = [],
        public array $objectClasses = [],
        public array $matchingRules = [],
        public array $syntaxes = [],
    ) {
        $attributes = [];
        foreach ($attributeTypes as $type) {
            foreach ([$type->oid, ...$type->names] as $key) {
                $attributes[strtolower($key)] = $type;
            }
        }
        $classes = [];
        foreach ($objectClasses as $class) {
            foreach ([$class->oid, ...$class->names] as $key) {
                $classes[strtolower($key)] = $class;
            }
        }
        $this->attributeIndex = $attributes;
        $this->classIndex = $classes;
    }

    /**
     * Builds the schema from a subschema subentry.
     *
     * @param bool $skipInvalid Ignore unparsable definitions instead of
     *     throwing.
     * @throws InvalidLdapSchemaException
     */
    public static function fromEntry(LdapEntry $subschema, bool $skipInvalid = false): self
    {
        $build = static function (string $attribute, callable $factory) use ($subschema, $skipInvalid): array {
            $result = [];
            foreach ($subschema->values($attribute) as $definition) {
                try {
                    $result[] = $factory(LdapSchemaParser::parse($definition));
                } catch (InvalidLdapSchemaException $e) {
                    if (!$skipInvalid) {
                        throw $e;
                    }
                }
            }

            return $result;
        };
        $generic = static fn(array $p): LdapSchemaDefinition => new LdapSchemaDefinition(
            $p['oid'],
            $p['values']['name'] ?? [],
            $p['values']['desc'][0] ?? null,
        );

        return new self(
            $build('attributeTypes', LdapAttributeType::fromParsed(...)),
            $build('objectClasses', LdapObjectClass::fromParsed(...)),
            $build('matchingRules', $generic),
            $build('ldapSyntaxes', $generic),
        );
    }

    public function attributeType(string $nameOrOid): ?LdapAttributeType
    {
        return $this->attributeIndex[strtolower($nameOrOid)] ?? null;
    }

    public function objectClass(string $nameOrOid): ?LdapObjectClass
    {
        return $this->classIndex[strtolower($nameOrOid)] ?? null;
    }

    public function hasAttributeType(string $nameOrOid): bool
    {
        return $this->attributeType($nameOrOid) !== null;
    }

    public function hasObjectClass(string $nameOrOid): bool
    {
        return $this->objectClass($nameOrOid) !== null;
    }

    /**
     * Object classes from the class up to the root of its hierarchy.
     * Excludes the class itself.
     *
     * @return list<LdapObjectClass>
     * @throws InvalidArgumentException for an unknown class
     */
    public function superclasses(string $class): array
    {
        $result = [];
        $seen = [];
        $queue = $this->requireClass($class)->superiors;
        while ($queue !== []) {
            $parent = $this->objectClass((string) array_shift($queue));
            if ($parent === null || isset($seen[$parent->oid])) {
                continue;
            }
            $seen[$parent->oid] = true;
            $result[] = $parent;
            array_push($queue, ...$parent->superiors);
        }

        return $result;
    }

    /**
     * Mandatory attributes of a class.
     *
     * @return list<string>
     * @throws InvalidArgumentException for an unknown class
     */
    public function must(string $class, bool $inherited = true): array
    {
        return $this->collect($class, $inherited, static fn(LdapObjectClass $c): array => $c->must);
    }

    /**
     * Optional attributes of a class.
     *
     * @return list<string>
     * @throws InvalidArgumentException for an unknown class
     */
    public function may(string $class, bool $inherited = true): array
    {
        return $this->collect($class, $inherited, static fn(LdapObjectClass $c): array => $c->may);
    }

    /**
     * Whether values of the attribute should be handled as binary.
     *
     * Octet strings and JPEG resolved through the attribute's supertypes.
     */
    public function isBinary(string $attribute): bool
    {
        foreach ($this->attributeChain($attribute) as $type) {
            if ($type->syntax !== null) {
                return in_array($type->syntax, [
                    LdapAttributeType::SYNTAX_OCTET_STRING,
                    LdapAttributeType::SYNTAX_JPEG,
                ], true);
            }
        }

        return false;
    }

    /**
     * Checks a model against the schema and returns human-readable problems;
     * an empty list means the entry looks valid.
     *
     * @return list<string>
     */
    public function violations(LdapEntryModel $model): array
    {
        $attributes = [];
        foreach ($model->attributes() as $name => $values) {
            $attributes[strtolower((string) $name)] = [(string) $name, array_values((array) $values)];
        }
        $classNames = $attributes['objectclass'][1] ?? [];
        if ($classNames === []) {
            return ['entry has no objectClass'];
        }

        $problems = [];
        $allowed = ['objectclass' => true];
        $required = [];
        $structural = false;
        foreach ($classNames as $name) {
            $class = $this->objectClass($name);
            if ($class === null) {
                $problems[] = "Unknown objectClass $name";
                continue;
            }
            $structural = $structural || $class->kind === ObjectClassKind::Structural;
            foreach ([...$this->must($name), ...$this->may($name)] as $attribute) {
                $allowed[$this->canonical($attribute)] = true;
            }
            foreach ($this->must($name) as $attribute) {
                $required[$this->canonical($attribute)] = $attribute;
            }
        }
        if (!$structural && count($problems) < count($classNames)) {
            $problems[] = 'entry has no structural objectClass';
        }
        $present = [];
        foreach (array_keys($attributes) as $key) {
            $present[$this->canonical($key)] = true;
        }
        foreach ($required as $key => $attribute) {
            if (!isset($present[$key])) {
                $problems[] = "Missing required attribute $attribute";
            }
        }

        foreach ($attributes as [$name, $values]) {
            $type = $this->attributeType($name);
            if ($type === null) {
                $problems[] = "Unknown attribute type $name";
                continue;
            }
            if ($type->noUserModification) {
                $problems[] = "Attribute $name is not user modifiable";
            }
            if ($type->singleValue && count($values) > 1) {
                $problems[] = "Attribute $name is single-valued";
            }
            if ($type->isUserApplication() && !$this->isAllowed($type, $allowed)) {
                $problems[] = "Attribute $name is not allowed by the objectClasses";
            }
        }

        return $problems;
    }

    /**
     * @param array<string, true> $allowed canonical names
     */
    private function isAllowed(LdapAttributeType $type, array $allowed): bool
    {
        foreach ($this->attributeChain($type->oid) as $candidate) {
            if (isset($allowed[$this->canonical($candidate->name())])) {
                return true;
            }
        }

        return false;
    }

    /**
     * The attribute type followed by its supertypes.
     *
     * @return list<LdapAttributeType>
     */
    private function attributeChain(string $attribute): array
    {
        $chain = [];
        $type = $this->attributeType($attribute);
        while ($type !== null && !in_array($type, $chain, true)) {
            $chain[] = $type;
            $type = $type->superior === null ? null : $this->attributeType($type->superior);
        }

        return $chain;
    }

    private function canonical(string $attribute): string
    {
        return strtolower($this->attributeType($attribute)?->name() ?? $attribute);
    }

    private function requireClass(string $class): LdapObjectClass
    {
        return $this->objectClass($class) ?? throw new InvalidArgumentException('Unknown object class ' . $class);
    }

    /**
     * @param callable(LdapObjectClass): list<string> $select
     * @return list<string>
     */
    private function collect(string $class, bool $inherited, callable $select): array
    {
        $classes = [$this->requireClass($class)];
        if ($inherited) {
            array_push($classes, ...$this->superclasses($class));
        }
        $result = [];
        foreach ($classes as $c) {
            foreach ($select($c) as $attribute) {
                $result[strtolower($attribute)] ??= $attribute;
            }
        }

        return array_values($result);
    }
}
