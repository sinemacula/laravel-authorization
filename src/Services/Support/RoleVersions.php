<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException;
use SineMacula\Laravel\Authorization\Models\Role;

/**
 * Keeps the version of a role's definition, which rises with every change to
 * its row or to the permissions it carries. The model in hand takes on the
 * version as stored.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RoleVersions
{
    /**
     * Return the check of a record write that locks the role about to be
     * written and refuses a version other than the one expected.
     *
     * @param  int|null  $expected
     * @return \Closure(\SineMacula\Laravel\Authorization\Models\Role): void
     */
    public static function expecting(?int $expected): \Closure
    {
        return static function (Role $role) use ($expected): void {
            self::lock($role, $expected);
        };
    }

    /**
     * Lock the role's row until the transaction ends, and refuse a version
     * other than the one expected, when one is.
     *
     * The lock is exclusive and taken before anything is written: a permission
     * inserted first would hold the row shared through its foreign key, and two
     * such changes raising the version would deadlock.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  int|null  $expected
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     */
    public static function lock(Role $role, ?int $expected): void
    {
        $stored = self::stored($role, true);

        if ($expected !== null && $stored !== $expected) {
            throw new RoleVersionMismatchException($role->name, $expected, $stored);
        }

        self::carry($role, $stored);
    }

    /**
     * Raise the version by one from what is stored, never from the model, which
     * may be stale.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     */
    public static function raise(Role $role): void
    {
        $role->newQueryWithoutScopes()->whereKey($role->getKey())->toBase()->increment('version');

        self::carry($role, self::stored($role, false));
    }

    /**
     * Set the version on the model as if it was read with it.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  int|null  $version
     * @return void
     */
    public static function carry(Role $role, ?int $version): void
    {
        if ($version === null) {
            return;
        }

        $role->setAttribute('version', $version);
        $role->syncOriginalAttribute('version');
    }

    /**
     * Read the version stored for the role on the write connection, or null
     * when its row is gone.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  bool  $isLocked
     * @return int|null
     */
    private static function stored(Role $role, bool $isLocked): ?int
    {
        $query = $role->newQueryWithoutScopes()->useWritePdo()->whereKey($role->getKey())->toBase();

        /** @var int|numeric-string|null $version */
        $version = ($isLocked ? $query->lockForUpdate() : $query)->value('version');

        return $version === null ? null : (int) $version;
    }
}
