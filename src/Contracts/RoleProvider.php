<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Contracts;

/**
 * Contract for declaring the platform's system roles in code.
 *
 * Classes registered in `authorization.role_providers` are resolved through the
 * container by `authorization:sync`, which writes the roles they return as
 * platform system roles once the permission catalogue is synced. Booting never
 * resolves a provider or writes a `Role` row.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface RoleProvider
{
    /**
     * Return the roles this provider declares.
     *
     * @return list<\SineMacula\Laravel\Authorization\Support\RoleDefinition>
     */
    public function roles(): array;
}
