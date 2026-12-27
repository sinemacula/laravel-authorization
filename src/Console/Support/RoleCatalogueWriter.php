<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Console\Support;

use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\Support\CatalogueKeys;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionEvents;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionTable;
use SineMacula\Laravel\Authorization\Services\Support\RoleVersions;
use SineMacula\Laravel\Authorization\Services\Support\StoredRecords;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Writes the declared roles a role diff adds or updates, inside the sync's
 * operation and transaction, once the permission catalogue is written.
 *
 * A role is created as a platform system role with its declared key through the
 * configured role model, so its observer runs. A role's name, rank, description
 * and grant limits, and the permissions it carries directly, are changed
 * through `forceSystem()`, so each change is reported with
 * `SystemOverrideUsed`, and each declared permission is granted forever, an
 * expiring grant of it made permanent. The events are dispatched once the sync
 * commits.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleCatalogueWriter
{
    /**
     * Write the roles the diff adds or updates.
     *
     * @param  \SineMacula\Laravel\Authorization\Console\Support\RoleDiff  $diff
     * @return void
     *
     * @throws \Throwable
     */
    public function apply(RoleDiff $diff): void
    {
        $permissions = self::platformPermissions();

        foreach ([...$diff->add, ...$diff->update] as $change) {
            self::carry(self::saved($change), $change, $permissions);
        }
    }

    /**
     * Return the role with the declaration's columns written: created when it
     * has no row, else updated when they differ.
     *
     * @param  \SineMacula\Laravel\Authorization\Console\Support\RoleChange  $change
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function saved(RoleChange $change): Role
    {
        $definition = $change->definition;
        $columns    = [
            'name'        => $definition->name,
            'rank'        => $definition->rank,
            'description' => $definition->description,
            'placement'   => $definition->placement,
            'grantees'    => $definition->grantees,
        ];

        if ($change->row === null) {
            /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $class */
            $class = ModelClasses::get('role');
            $role  = (new $class)->forceFill(['guard' => $definition->guard, 'is_system' => true, ...$columns]);

            CatalogueKeys::assign($role, $definition->key);

            $role->save();

            return $role;
        }

        if ($change->changesRole()) {
            $change->row->forceSystem()->forceFill($columns)->save();
        }

        return $change->row;
    }

    /**
     * Grant the role each declared permission it does not carry forever and
     * revoke those the declaration leaves out, then report the change.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Console\Support\RoleChange  $change
     * @param  array<string, \SineMacula\Laravel\Authorization\Models\Permission>  $permissions
     * @return void
     *
     * @throws \Throwable
     */
    private static function carry(Role $role, RoleChange $change, array $permissions): void
    {
        $operation = OperationScope::current($role);
        $table     = new RolePermissionTable($role);
        $events    = [];

        foreach ($change->grant as $definition) {
            $permission = $permissions[$definition->key()];
            $written    = StoredRecords::written($table->grant($permission->id, null), 'permission', $permission, $role);
            $events     = [...$events, ...RolePermissionEvents::granted($operation, $role, $permission, $written, null)];
        }

        $role->permissions()->detach(\array_map(static fn (Permission $permission): string => $permission->id, $change->revoke));

        foreach ($change->revoke as $permission) {
            $events[] = RolePermissionEvents::revoked($operation, $role, $permission);
        }

        $role->forceSystem()->dispatchRelationChange('permission-change', ...$events);

        if ($events === []) {
            return;
        }

        RoleVersions::raise($role);
    }

    /**
     * Return the platform's permissions by name and guard.
     *
     * @return array<string, \SineMacula\Laravel\Authorization\Models\Permission>
     */
    private static function platformPermissions(): array
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Permission> $class */
        $class       = ModelClasses::get('permission');
        $permissions = [];

        /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $rows */
        $rows = TenantChain::whereNullTenant((new $class)->newQueryWithoutScope(TenantScope::class), 'tenant_type', 'tenant_id')->get()->all();

        foreach ($rows as $row) {
            $permissions[PermissionDefinition::keyOf($row->name, $row->guard)] = $row;
        }

        return $permissions;
    }
}
