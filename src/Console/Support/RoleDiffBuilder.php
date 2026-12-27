<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Console\Support;

use Illuminate\Database\Eloquent\Builder;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Database\RolePermissionRelation;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Compares the declared roles with the stored roles, on the write connection
 * outside every tenant scope. The rows of the declared keys, and the
 * permissions they carry, are read under a row lock, so they hold until the
 * sync commits.
 *
 * A declaration is matched with the row of its key, which must be a platform
 * system role of the same guard. A declaration whose key another kind of row
 * holds, whose guard differs from its row's, whose name and guard another
 * platform role holds, or which takes a name a tenant role holds for an
 * overlapping guard, which the role observer would refuse, is refused with
 * `InvalidRoleCatalogueException`: the sync never adopts a role, and leaves a
 * guard change to a migration of the application's own. A change of a role's
 * grant limits that a live grant of it breaks is refused too (see
 * `RoleLimitConflicts`).
 *
 * The permissions a row carries directly, live or expired, are compared with
 * the declared ones by name and guard, so a dry run compares them before the
 * permission catalogue is written.
 *
 * @phpstan-import-type DeclaredRole from \SineMacula\Laravel\Authorization\Support\RoleCatalogue
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleDiffBuilder
{
    /**
     * Build the diff between the declared roles and the stored ones.
     *
     * @param  list<DeclaredRole>  $roles
     * @return \SineMacula\Laravel\Authorization\Console\Support\RoleDiff
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    public function build(array $roles): RoleDiff
    {
        $definitions = \array_column($roles, 'definition');
        $declared    = self::query()->whereIn('catalogue_key', \array_column($definitions, 'key'))->lockForUpdate()->get()->all();
        $rows        = self::keyed($declared, static fn (Role $row): string => (string) $row->catalogue_key);
        $ids         = \array_values(\array_map(static fn (Role $row): string => $row->id, $rows));
        $platform    = TenantChain::whereNullTenant(self::query(), 'tenant_type', 'tenant_id')->get()->all();
        $byName      = self::keyed($platform, self::keyOf(...));
        $tenantRoles = self::query()->whereNotNull('tenant_type')->whereIn('name', \array_column($definitions, 'name'))->get()->all();
        $held        = self::held($ids);
        $add         = $update = $unchanged = [];

        foreach ($roles as ['definition' => $definition, 'permissions' => $permissions]) {
            $row = $rows[$definition->key] ?? null;

            self::assertSyncable($definition, $row, $byName[PermissionDefinition::keyOf($definition->name, $definition->guard)] ?? null, $tenantRoles);

            $change = self::change($definition, $row, $permissions, $row === null ? [] : $held[$row->id] ?? []);

            match (true) {
                $row === null        => $add[]       = $change,
                $change->isChanged() => $update[]    = $change,
                default              => $unchanged[] = $change,
            };
        }

        $undeclared = \array_values(\array_filter($platform, static fn (Role $row): bool => $row->is_system && !\in_array($row->id, $ids, true)));

        \usort($undeclared, static fn (Role $left, Role $right): int => \strcmp(self::keyOf($left), self::keyOf($right)));

        RoleLimitConflicts::assertNone($update);

        return new RoleDiff($add, $update, $undeclared, $unchanged);
    }

    /**
     * Return a query for the configured role model, outside every scope.
     *
     * @return \Illuminate\Database\Eloquent\Builder<\SineMacula\Laravel\Authorization\Models\Role>
     */
    private static function query(): Builder
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $class */
        $class = ModelClasses::get('role');

        /** @var \Illuminate\Database\Eloquent\Builder<\SineMacula\Laravel\Authorization\Models\Role> */
        return (new $class)->newQueryWithoutScopes()->useWritePdo();
    }

    /**
     * Refuse a declaration the stored roles conflict with.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  \SineMacula\Laravel\Authorization\Models\Role|null  $row
     * @param  \SineMacula\Laravel\Authorization\Models\Role|null  $holder
     * @param  array<\SineMacula\Laravel\Authorization\Models\Role>  $tenantRoles
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    private static function assertSyncable(RoleDefinition $definition, ?Role $row, ?Role $holder, array $tenantRoles): void
    {
        $name   = $definition->name;
        $guard  = $definition->guard;
        $reason = match (true) {
            $row    !== null && ($row->tenant_type !== null || !$row->is_system) => 'its key belongs to a role that is not a platform system role.',
            $row    !== null && ($row->guard ?? '') !== ($guard ?? '')           => 'its guard differs from the stored role\'s; change a role\'s guard in a migration.',
            $holder !== null && $holder->id !== $row?->id                        => "another platform role holds the name '{$name}' for its guard.",
            self::isTakenByATenant($definition, $tenantRoles)                    => "a tenant role holds the name '{$name}' for an overlapping guard.",
            default                                                              => null,
        };

        if ($reason !== null) {
            throw new InvalidRoleCatalogueException("role {$definition->key}", $reason);
        }
    }

    /**
     * Determine whether a tenant role holds the declared name for a guard that
     * overlaps the declared one: the same, or either guard-agnostic.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  array<\SineMacula\Laravel\Authorization\Models\Role>  $tenantRoles
     * @return bool
     */
    private static function isTakenByATenant(RoleDefinition $definition, array $tenantRoles): bool
    {
        foreach ($tenantRoles as $role) {
            if ($role->name === $definition->name && ($role->guard === null || $definition->guard === null || $role->guard === $definition->guard)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return what the sync changes for the declaration: the declared
     * permissions the row does not carry forever, and those it carries that the
     * declaration leaves out.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  \SineMacula\Laravel\Authorization\Models\Role|null  $row
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $permissions
     * @param  array<string, \SineMacula\Laravel\Authorization\Models\Permission>  $held
     * @return \SineMacula\Laravel\Authorization\Console\Support\RoleChange
     */
    private static function change(RoleDefinition $definition, ?Role $row, array $permissions, array $held): RoleChange
    {
        $grant = [];

        foreach ($permissions as $permission) {
            $carried = $held[$permission->key()] ?? null;

            unset($held[$permission->key()]);

            if ($carried !== null && $carried->getAttribute('held_until') === null) {
                continue;
            }

            $grant[] = $permission;
        }

        return new RoleChange($definition, $row, $grant, \array_values($held));
    }

    /**
     * Return the permissions each role carries directly, live or expired, by
     * role id, then by name and guard.
     *
     * @param  list<string>  $ids
     * @return array<string, array<string, \SineMacula\Laravel\Authorization\Models\Permission>>
     */
    private static function held(array $ids): array
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Permission> $class */
        $class = ModelClasses::get('permission');
        $model = new $class;
        $table = RolePermissionRelation::table();
        $held  = [];

        /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $rows */
        $rows = $model->newQueryWithoutScopes()
            ->useWritePdo()
            ->join($table, "{$table}.permission_id", '=', $model->qualifyColumn('id'))
            ->whereIn("{$table}.role_id", $ids)
            ->lockForUpdate()
            ->get([$model->qualifyColumn('*'), "{$table}.role_id as held_by", "{$table}.expires_at as held_until"])
            ->all();

        foreach ($rows as $row) {
            /** @var string $role */
            $role = $row->getAttribute('held_by');

            $held[$role][PermissionDefinition::keyOf($row->name, $row->guard)] = $row;
        }

        return $held;
    }

    /**
     * Return the key of the name and guard of the role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return string
     */
    private static function keyOf(Role $role): string
    {
        return PermissionDefinition::keyOf($role->name, $role->guard);
    }

    /**
     * Key the rows by the key the callback gives each.
     *
     * @param  array<\SineMacula\Laravel\Authorization\Models\Role>  $rows
     * @param  \Closure(\SineMacula\Laravel\Authorization\Models\Role): string  $key
     * @return array<string, \SineMacula\Laravel\Authorization\Models\Role>
     */
    private static function keyed(array $rows, \Closure $key): array
    {
        $keyed = [];

        foreach ($rows as $row) {
            $keyed[$key($row)] = $row;
        }

        return $keyed;
    }
}
