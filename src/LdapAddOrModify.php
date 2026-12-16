<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 */

namespace Horde\Ldap;

/**
 * Upsert: Try to add the entry.
 * If that fails instead replace its attributes. See {@see LdapClient::addOrModify()}.
 *
 * The fallback replaces every attribute of the model apart from the entry's RDN.
 */
final readonly class LdapAddOrModify
{
    public function __construct(public LdapEntryModel $model) {}

    public function addRequest(): LdapAddRequest
    {
        return new LdapAddRequest($this->model);
    }

    public function modifyRequest(): LdapModifyRequest
    {
        $dn = $this->model->dn();
        $rdnAttributes = [];
        foreach (explode('+', $dn->rdn()) as $ava) {
            $rdnAttributes[strtolower(trim(explode('=', $ava, 2)[0]))] = true;
        }
        $request = LdapModifyRequest::for($dn);
        foreach ($this->model->attributes() as $name => $values) {
            $name = (string) $name;
            if (isset($rdnAttributes[strtolower($name)])) {
                continue;
            }
            $request = $request->replace($name, ...array_values((array) $values));
        }

        return $request;
    }
}
