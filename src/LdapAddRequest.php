<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

use InvalidArgumentException;

final readonly class LdapAddRequest
{
    /** @var array<string, list<string>> */
    public array $attributes;

    public LdapDn $dn;

    public function __construct(LdapEntryModel $model)
    {
        $dn = $model->dn();
        if ($dn->isEmpty()) {
            throw new InvalidArgumentException('Cannot add an entry with an empty DN');
        }
        $attributes = [];
        foreach ($model->attributes() as $name => $values) {
            $values = array_values((array) $values);
            if ($values !== []) {
                $attributes[(string) $name] = $values;
            }
        }
        if ($attributes === []) {
            throw new InvalidArgumentException('Cannot add an entry without attributes');
        }
        $this->dn = $dn;
        $this->attributes = $attributes;
    }

    public function entry(): LdapEntry
    {
        return new LdapEntry($this->dn, $this->attributes);
    }

    public function hasObjectClass(): bool
    {
        foreach ($this->attributes as $name => $_) {
            if (strtolower($name) === 'objectclass') {
                return true;
            }
        }

        return false;
    }
}
