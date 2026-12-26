<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException;
use SineMacula\Laravel\Authorization\Models\Role;

/**
 * Keeps a role's catalogue key to the sync: a key is given only as the sync
 * creates the role, never changes after that, and holds its role a system role,
 * `forceSystem()` included.
 *
 * @managed-static
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class CatalogueKeys
{
    /** @var \WeakMap<\SineMacula\Laravel\Authorization\Models\Role, string>|null The key the sync gave each role it is creating. */
    private static ?\WeakMap $assigned = null;

    /**
     * Give the key to a role the sync is about to create.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  string  $key
     * @return void
     */
    public static function assign(Role $role, string $key): void
    {
        $role->setAttribute('catalogue_key', $key);

        $assigned        = self::$assigned ??= new \WeakMap;
        $assigned[$role] = $key;
    }

    /**
     * Refuse to create a role with a key the sync did not give it, or with one
     * and no system flag. A key given is good for one creation.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException
     */
    public static function assertAssigned(Role $role): void
    {
        $key      = $role->getAttribute('catalogue_key');
        $assigned = self::$assigned[$role] ?? null;

        unset(self::$assigned[$role]);

        if ($key !== $assigned || ($key !== null && $role->getAttribute('is_system') !== true)) {
            throw new CatalogueKeyProtectedException($role->name);
        }
    }

    /**
     * Refuse to update a role with another key than it is stored with, or to
     * stop one with a key being a system role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException
     */
    public static function assertKept(Role $role): void
    {
        $isUnprotected = $role->isDirty('is_system') && $role->getAttribute('is_system') !== true;

        if ($role->isDirty('catalogue_key') || ($isUnprotected && self::of($role) !== null)) {
            throw new CatalogueKeyProtectedException($role->name);
        }
    }

    /**
     * Return the key the role is stored with, null for none, read from the
     * write connection only when the model was loaded without it.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return string|null
     */
    public static function of(Role $role): ?string
    {
        /** @var array<string, mixed> $stored */
        $stored = $role->getRawOriginal();

        /** @var string|null */
        return \array_key_exists('catalogue_key', $stored)
            ? $stored['catalogue_key']
            : $role->newQueryWithoutScopes()->useWritePdo()->whereKey($role->getKey())->value('catalogue_key');
    }
}
