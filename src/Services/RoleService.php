<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\OperationResource;
use SineMacula\Laravel\Authorization\Concerns\HasContainerInstance;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Contracts\AuthorizableTenant;
use SineMacula\Laravel\Authorization\Contracts\AuthorizationEvent;
use SineMacula\Laravel\Authorization\Database\DisplayName;
use SineMacula\Laravel\Authorization\Database\LiveGrants;
use SineMacula\Laravel\Authorization\Diagnostics\PackageState;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Events\Role\PermissionRevoked as RolePermissionRevoked;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\Support\RecordWriter;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionEvents;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionTable;
use SineMacula\Laravel\Authorization\Services\Support\RoleVersions;
use SineMacula\Laravel\Authorization\Services\Support\StoredRecords;
use SineMacula\Laravel\Authorization\Services\Support\SyncTargets;
use SineMacula\Laravel\Authorization\Support\DeclaredPermissions;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\GuardScopedLookup;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Creates, renames, describes, re-parents, deletes and lists roles, and grants,
 * revokes and syncs the permissions a role carries.
 *
 * Every write runs in one transaction on the package's connection, through the
 * role class `authorization.models.role` configures, so the role observer, name
 * validation and system protection apply. A change to a system role's
 * permissions is refused with `SystemRoleProtectedException` unless
 * `forceSystem()` on the role given unlocked it, and reported with
 * `SystemOverrideUsed`, as a change to its columns is; a delegated call works
 * on the role as stored, which carries no unlock. A role named by a string is
 * looked up under the package's default guard; a permission named by a string
 * under the role's own guard, else the default, among the permissions visible
 * in the tenant that owns the role, or among the platform's for a platform
 * role. A role model that has not been saved, as the role or as the parent, is
 * refused with `UnsavedRecordException`.
 *
 * Setting a parent locks the role and the parent, and the observer walks the
 * parent's ancestors under the same lock and outside the tenant scope, so two
 * concurrent re-parentings cannot close a cycle between them, and a cycle
 * through another tenant's role is refused as well. A parent that would leave a
 * holder of the role, or of a role below it, holding both roles of a declared
 * pair where their reach overlaps is refused with
 * `RoleExclusionConflictException`, trusted or delegated, once the change is
 * decided (see `Exclusions\Support\ExclusionGuard`).
 *
 * A role's grant of a permission may carry an expiry, after which it no longer
 * counts. Granting a permission the role carries with the same expiry changes
 * nothing, and a concurrent duplicate never surfaces a unique-constraint
 * violation. A permission, or a role, deleted before or while the permission is
 * granted is refused with `InvalidGrantTargetException` on every driver, and a
 * grant whose row a concurrent change kept from being written with
 * `UnwrittenGrantException`; either rolls the call back. The role and role
 * permission events are dispatched once the write commits, on the package's
 * connection, and only for a write that changed something.
 *
 * A permission is granted, or listed by a sync, only when its name covers a
 * declared permission (see `Support\DeclaredPermissions`), else the call throws
 * `UndeclaredPermissionException` before anything is written. A role keeps an
 * undeclared permission it carries until it is revoked.
 *
 * Each write, and `list()`, takes the acting context making the call as
 * `$actor`: null for trusted system work, such as seeders, migrations and
 * console commands. A write with an acting context is delegated administration:
 * each change it makes is decided as the actor, through `check()`, on the
 * change's operation resource, inside the write's transaction before anything
 * is written, and the first refused throws the decision's
 * `AuthorizationException`, leaving nothing written. A change to the role
 * itself is decided under `authorization:role.create`, `.rename`, `.update`,
 * `.delete` or `.parent.set`; adding a permission, a new grant or a changed
 * expiry, under `authorization:permission.grant`, and removing one under
 * `authorization:permission.revoke`, each in the tenant that owns the role. A
 * sync decides a grant of each listed permission the role does not carry live
 * and a revocation of each it drops; one it carries live decides nothing. A
 * revocation by name decides each permission the role carries of that name; one
 * by model decides that permission whether the role carries it or not. Every
 * change is made only from the tenant that owns the role, a platform role's
 * from the platform, or it is refused as `administration.owner`. Removing a
 * permission only narrows, so it is then allowed on its action alone. Adding
 * one, or setting or replacing the parent, hands something new to every holder
 * of the role and of the roles below it: each must be one the actor
 * administers, junior to it and not itself without
 * `authorization:administration.self` (the impact check), and the actor must be
 * able to hand out what is added, the parent's whole authority included, or it
 * is refused as the first rule that fails refuses it; a parent replaced or
 * cleared whose chain carries a deny is refused as `administration.unprovable`.
 * A role is created only junior to the actor, owned by the tenant `create()` is
 * given, else by the platform, so a tenant's administrator creates its tenant's
 * roles from that tenant's context; a rename reaches every holder as a new
 * grant would, and a role a deny reaches is never deleted (see
 * `DefinitionConstraints`). A delegated change weighs, and writes, the role as
 * stored, discarding changes to the model in hand that were not saved, and the
 * permission it adds as stored (see `StoredRecords`). `list()` with an acting
 * context is decided as the actor under `authorization:role.read`, on no
 * resource, in the scope in place, before anything is read (see
 * `ActingContext::authorizeAction()`). Every event a write dispatches carries
 * the operation, with the actor, its mode and the actions, once the write
 * commits; the actor is never read from the authenticated user.
 *
 * A change to a role, or its deletion, may name the version the caller read.
 * The role is locked until the transaction ends once the change is decided, and
 * one at another version is refused with `RoleVersionMismatchException`, even
 * when the call would change nothing. A role's version rises with each call
 * that changes its row or its permissions, by one however many permissions
 * change, and the role given, or returned, carries it (see
 * `Support\RoleVersions`).
 *
 * Every operation refuses while the package is not healthy (see
 * `PackageState`), before it reads or writes.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class RoleService
{
    use HasContainerInstance;

    /**
     * Create a role, owned by the tenant given, or by the platform for none. A
     * role given no id is given a new one.
     *
     * @param  string  $name
     * @param  string|null  $guard
     * @param  string|null  $description
     * @param  int|null  $rank
     * @param  string|null  $id
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Contracts\AuthorizableTenant|null  $tenant
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \Throwable
     */
    public function create(
        string $name,
        ?string $guard = null,
        ?string $description = null,
        ?int $rank = null,
        ?string $id = null,
        ?ActingContext $actor = null,
        AuthorizableTenant|Model|null $tenant = null,
    ): Role {
        PackageState::guardCurrent();

        $attributes = ['name' => $name, 'guard' => $guard, 'description' => $description, 'rank' => $rank];

        return RecordWriter::create($actor, PackagePermissions::ROLE_CREATE, RecordWriter::ownedBy(new (self::roleClass()), $tenant), $id, $attributes);
    }

    /**
     * Rename a role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  string  $name
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function rename(Role|string $role, string $name, ?ActingContext $actor = null, ?int $expectedVersion = null): Role
    {
        PackageState::guardCurrent();

        $attributes = ['name' => $name];

        return RecordWriter::save($actor, PackagePermissions::ROLE_RENAME, static fn (): Role => self::resolve($role), $attributes, RoleVersions::expecting($expectedVersion));
    }

    /**
     * Set or clear a role's description.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  string|null  $description
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function describe(Role|string $role, ?string $description, ?ActingContext $actor = null, ?int $expectedVersion = null): Role
    {
        PackageState::guardCurrent();

        $attributes = ['description' => $description];

        return RecordWriter::save($actor, PackagePermissions::ROLE_UPDATE, static fn (): Role => self::resolve($role), $attributes, RoleVersions::expecting($expectedVersion));
    }

    /**
     * Set or clear the name a role is shown under, which never identifies it
     * and need not be unique (see `Database\DisplayName`).
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  string|null  $displayName
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function setDisplayName(Role|string $role, ?string $displayName, ?ActingContext $actor = null, ?int $expectedVersion = null): Role
    {
        PackageState::guardCurrent();

        $attributes = ['display_name' => DisplayName::normalize($displayName)];

        return RecordWriter::save($actor, PackagePermissions::ROLE_UPDATE, static fn (): Role => self::resolve($role), $attributes, RoleVersions::expecting($expectedVersion));
    }

    /**
     * Delete a role, and with it every grant of it. The deleted event lists
     * every grantee that held it and every permission it carried.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function delete(Role|string $role, ?ActingContext $actor = null, ?int $expectedVersion = null): void
    {
        PackageState::guardCurrent();

        RecordWriter::delete($actor, PackagePermissions::ROLE_DELETE, static fn (): Role => self::resolve($role), RoleVersions::expecting($expectedVersion));
    }

    /**
     * Find the role the name answers under the guard (the package default when
     * none is given), in the order `GuardScopedLookup` ranks the rows: the
     * current tenant's before the platform's, then a guard-specific row before
     * a guard-agnostic one, then the lowest primary key.
     *
     * @param  string  $name
     * @param  string|null  $guard
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException
     */
    public function find(string $name, ?string $guard = null): Role
    {
        PackageState::guardCurrent();

        return self::lookup($name, $guard);
    }

    /**
     * List the roles the tenant scope shows, by name; with a guard, only those
     * of that guard or guard-agnostic.
     *
     * @param  string|null  $guard
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return \Illuminate\Database\Eloquent\Collection<int, \SineMacula\Laravel\Authorization\Models\Role>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException
     */
    public function list(?string $guard = null, ?ActingContext $actor = null): Collection
    {
        PackageState::guardCurrent();

        $actor?->authorizeAction(PackagePermissions::ROLE_READ);

        // @phpstan-ignore staticMethod.dynamicCall
        return self::roleClass()::query()
            ->when($guard !== null, static fn (Builder $query) => $query->where(static fn (Builder $inner) => $inner->where('guard', $guard)->orWhereNull('guard')))
            ->orderBy('name')
            ->get();
    }

    /**
     * Set or clear a role's parent.
     *
     * The role and the parent are locked first, in key order, then the parent's
     * ancestors as the observer walks them, outside the tenant scope. A parent
     * that is the role itself, or one of its descendants, throws
     * `RoleHierarchyCycleException`. A parent named by a string is looked up
     * under the role's guard.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string|null  $parent
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function setParent(Role|string $role, Role|string|null $parent, ?ActingContext $actor = null, ?int $expectedVersion = null): Role
    {
        PackageState::guardCurrent();

        $operation = Operation::begin($actor, [PackagePermissions::ROLE_PARENT_SET]);

        /** @var \SineMacula\Laravel\Authorization\Models\Role */
        $model = OperationScope::run($operation, static function (Operation $operation) use ($actor, $role, $parent, $expectedVersion): Role {
            $model       = self::resolve($role, null, $actor);
            $parentModel = $parent === null ? null : self::resolve($parent, $model->guard);

            $actor?->authorizeIn($operation, OperationResource::definition(PackagePermissions::ROLE_PARENT_SET, $model, ['parent' => $parentModel?->id]));

            self::roleClass()::query()
                ->withoutGlobalScope(TenantScope::class)
                ->whereKey(\array_filter([$model->getKey(), $parentModel?->getKey()], static fn (mixed $key): bool => $key !== null))
                ->orderBy($model->getKeyName())
                ->lockForUpdate()
                ->get();

            RoleVersions::lock($model, $expectedVersion);

            $model->parent_id = $parentModel?->id;
            $model->save();

            return $model;
        }, $actor);

        return $role instanceof Role ? StoredRecords::adopt($role, $model) : $model;
    }

    /**
     * Grant a permission to a role, until the given expiry or forever.
     *
     * Granting a permission the role carries with the same expiry changes
     * nothing; a permission whose grant has expired is re-armed with the new
     * expiry, and a live grant given a different expiry has it changed.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Permission|string  $permission
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Enums\GrantOutcome
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function grantPermission(
        Role|string $role,
        Permission|string $permission,
        ?\DateTimeInterface $expiresAt = null,
        ?ActingContext $actor = null,
        ?int $expectedVersion = null,
    ): GrantOutcome {
        PackageState::guardCurrent();

        $operation = Operation::begin($actor, [PackagePermissions::PERMISSION_GRANT]);

        [$outcome, $version] = OperationScope::run($operation, static function (Operation $operation) use ($actor, $role, $permission, $expiresAt, $expectedVersion): array {
            $model = self::resolve($role, null, $actor);

            OperationScope::pins()?->lockGrantees($model);

            $target = self::permissionFor($model, $permission, $actor);

            DeclaredPermissions::assertStored($target);

            $actor?->authorizeIn($operation, OperationResource::grant(PackagePermissions::PERMISSION_GRANT, $model, $target, self::scopeOf($model), $expiresAt));

            RoleVersions::lock($model, $expectedVersion);

            $model->unsetRelation('permissions');

            $change = StoredRecords::written((new RolePermissionTable($model))->grant($target->id, $expiresAt), 'permission', $target, $model);

            self::changed($model, ...RolePermissionEvents::granted($operation, $model, $target, $change, $expiresAt));

            return [$change->outcome, $model->version];
        }, $actor);

        if ($role instanceof Role) {
            RoleVersions::carry($role->unsetRelation('permissions'), $version);
        }

        return $outcome;
    }

    /**
     * Revoke a permission from a role, and return how many were revoked: none
     * when the role did not carry it.
     *
     * A name revokes every permission of that name the role carries, under the
     * role's guard or guard-agnostic, among those visible in the tenant that
     * owns the role, or the platform's for a platform role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Permission|string  $permission
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return int
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function revokePermission(Role|string $role, Permission|string $permission, ?ActingContext $actor = null, ?int $expectedVersion = null): int
    {
        PackageState::guardCurrent();

        $operation = Operation::begin($actor, [PackagePermissions::PERMISSION_REVOKE]);

        [$revoked, $version] = OperationScope::run($operation, static function (Operation $operation) use ($actor, $role, $permission, $expectedVersion): array {
            $model = self::resolve($role, null, $actor);

            OperationScope::pins()?->lockGrantees($model);

            $held = self::heldPermissionIds($model);

            /** @var non-empty-list<\SineMacula\Laravel\Authorization\Models\Permission> $candidates */
            $candidates = \is_string($permission)
                ? GrantTarget::PERMISSION->named($permission, $model->guard, Reference::tenantOf($model) ?? new TenantChain)
                : [self::permissionFor($model, $permission, $actor)];
            $revoked = \array_values(\array_filter($candidates, static fn (Permission $target): bool => \in_array($target->id, $held, true)));
            $checked = $revoked === [] ? [$candidates[0]] : $revoked;

            $scope = self::scopeOf($model);

            $revoke = static fn (Permission $target): OperationResource => OperationResource::revoke(PackagePermissions::PERMISSION_REVOKE, $model, $target, $scope);

            $actor?->authorizeIn($operation, ...\array_map($revoke, $checked));

            RoleVersions::lock($model, $expectedVersion);

            $model->unsetRelation('permissions');
            $model->permissions()->detach(\array_map(static fn (Permission $target): string => $target->id, $revoked));

            $events = \array_map(static fn (Permission $target): RolePermissionRevoked => RolePermissionEvents::revoked($operation, $model, $target), $revoked);

            self::changed($model, ...$events);

            return [\count($revoked), $model->version];
        }, $actor);

        if ($role instanceof Role) {
            RoleVersions::carry($role->unsetRelation('permissions'), $version);
        }

        return $revoked;
    }

    /**
     * Replace a role's permissions with the given ones.
     *
     * A permission the role carries is kept as it is; one whose grant has
     * expired is re-armed with the given expiry, and one the role did not carry
     * is granted until it, or forever.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  array<int, \SineMacula\Laravel\Authorization\Models\Permission|string>  $permissions
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  int|null  $expectedVersion
     * @return \SineMacula\Laravel\Authorization\Services\SyncResult
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException
     * @throws \Throwable
     */
    public function syncPermissions(
        Role|string $role,
        array $permissions,
        ?\DateTimeInterface $expiresAt = null,
        ?ActingContext $actor = null,
        ?int $expectedVersion = null,
    ): SyncResult {
        PackageState::guardCurrent();

        $operation = Operation::begin($actor, [PackagePermissions::PERMISSION_GRANT, PackagePermissions::PERMISSION_REVOKE]);

        [$result, $version] = OperationScope::run($operation, static function (Operation $operation) use ($actor, $role, $permissions, $expiresAt, $expectedVersion): array {
            $model = self::resolve($role, null, $actor);

            // The role's chain and what it carries are locked before they are
            // read, so a permission the sync keeps as carried is carried until
            // the write, never one revoked meanwhile and written back.
            OperationScope::pins()?->lockGrantees($model);

            $held    = self::heldPermissionIds($model);
            $desired = self::desired($model, $permissions, $held, $actor);
            $revoked = \array_values(\array_diff($held, \array_map(static fn (Permission $target): string => $target->id, $desired)));
            $table   = new RolePermissionTable($model);
            $now     = Carbon::now('UTC');
            $changed = [];
            $events  = [];

            $live = $actor === null ? [] : self::heldPermissionIds($model, $now);

            $actor?->authorizeIn($operation, ...self::syncChanges($model, $desired, $revoked, $expiresAt, $live));

            RoleVersions::lock($model, $expectedVersion);

            $model->unsetRelation('permissions');
            $table->revoke($revoked);

            $changes = $table->rearmEach(\array_map(static fn (Permission $target): string => $target->id, \array_values($desired)), $held, $expiresAt, $now);

            foreach ($desired as $target) {
                $change = StoredRecords::written($changes[$target->id], 'permission', $target, $model);
                $events = [...$events, ...RolePermissionEvents::granted($operation, $model, $target, $change, $expiresAt)];

                // A permission decided as carried live is never written back:
                // one gone by the write was not what was decided.
                if ($change->changesAnyOf($target->id, $live)) {
                    throw DependencyChangedException::rows('role_permissions');
                }

                $changed[$change->outcome->value][] = $target->id;
            }

            /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $removed */
            $removed = GrantTarget::PERMISSION->find($revoked);

            foreach ($removed as $target) {
                $events[] = RolePermissionEvents::revoked($operation, $model, $target);
            }

            self::changed($model, ...$events);

            return [new SyncResult($changed[GrantOutcome::GRANTED->value] ?? [], $changed[GrantOutcome::REARMED->value] ?? [], $revoked), $model->version];
        }, $actor);

        if ($role instanceof Role) {
            RoleVersions::carry($role->unsetRelation('permissions'), $version);
        }

        return $result;
    }

    /**
     * Dispatch the events of a change to the role's permissions, and raise its
     * version once, however many there are; none means nothing changed.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthorizationEvent  ...$events
     * @return void
     *
     * @throws \Throwable
     */
    private static function changed(Role $role, AuthorizationEvent ...$events): void
    {
        $role->dispatchRelationChange('permission-change', ...$events);

        if ($events === []) {
            return;
        }

        RoleVersions::raise($role);
    }

    /**
     * Return the changes a sync of the role's permissions makes, each to be
     * decided before any is written: a grant of each listed permission the role
     * does not carry live (a new one, or one whose grant has expired and is
     * re-armed), the same permission kept unchanged for each it does carry
     * live, as read at the sync's instant once the role's rows are locked, and
     * a revocation of each it carries and the list leaves out. The sync re-arms
     * as of the same instant, so a permission decided as kept unchanged is
     * never re-armed; a sync that changes nothing at all decides its revocation
     * unchanged, so its action is still decided.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  array<array-key, \SineMacula\Laravel\Authorization\Models\Permission>  $desired
     * @param  list<string>  $revoked
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  list<string>  $live
     * @return non-empty-list<\SineMacula\Laravel\Authorization\Administration\OperationResource>
     */
    private static function syncChanges(Role $role, array $desired, array $revoked, ?\DateTimeInterface $expiresAt, array $live): array
    {
        $scope   = self::scopeOf($role);
        $changes = [];

        foreach ($desired as $target) {
            $changes[] = \in_array($target->id, $live, true)
                ? OperationResource::unchanged(PackagePermissions::PERMISSION_GRANT, $role, $target, $scope)
                : OperationResource::grant(PackagePermissions::PERMISSION_GRANT, $role, $target, $scope, $expiresAt);
        }

        /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $removed */
        $removed = GrantTarget::PERMISSION->find($revoked);

        foreach ($removed as $target) {
            $changes[] = OperationResource::revoke(PackagePermissions::PERMISSION_REVOKE, $role, $target, $scope);
        }

        return $changes === [] ? [OperationResource::unchanged(PackagePermissions::PERMISSION_REVOKE, $role, null, $scope)] : $changes;
    }

    /**
     * Return the scope a change to the role's permissions is decided in: the
     * tenant that owns the role, or the platform.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return \SineMacula\Laravel\Authorization\Support\GrantScope
     */
    private static function scopeOf(Role $role): GrantScope
    {
        return new GrantScope(Reference::tenantOf($role));
    }

    /**
     * Resolve the permissions a sync lists for the role, each once: a model as
     * given; for a name, every permission of it the role carries, else the one
     * the lookup ranks first.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  array<int, mixed>  $permissions
     * @param  list<string>  $held
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return array<array-key, \SineMacula\Laravel\Authorization\Models\Permission>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownPermissionException
     */
    private static function desired(Role $role, array $permissions, array $held, ?ActingContext $actor): array
    {
        $desired = [];

        /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $targets */
        foreach (SyncTargets::resolve(GrantTarget::PERMISSION, $permissions, $role->guard, $held, Reference::tenantOf($role) ?? new TenantChain, $actor) as $targets) {
            foreach ($targets as $target) {
                DeclaredPermissions::assertStored($target);

                $desired[$target->id] = $target;
            }
        }

        return $desired;
    }

    /**
     * Return the keys of the permissions the role carries, read from the role
     * permission pivot: every one, or, at the instant given, those it carries
     * live then.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \Illuminate\Support\Carbon|null  $liveAt
     * @return list<string>
     */
    private static function heldPermissionIds(Role $role, ?Carbon $liveAt = null): array
    {
        $pivot = $role->permissions()->newPivotQuery();
        $keys  = ($liveAt === null ? $pivot : LiveGrants::only($pivot, $role->permissions()->getTable(), $liveAt))->pluck('permission_id')->all();

        return \array_values(\array_map(static fn (mixed $key): string => \is_scalar($key) ? (string) $key : '', $keys));
    }

    /**
     * Resolve a permission for the role: a name under the role's guard, else
     * the package default, in the tenant that owns the role, or on the platform
     * for a platform role; a model once it is known to be a saved permission,
     * its row as stored for a delegated change (see `StoredRecords`), so the
     * change is weighed on the stored name.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  mixed  $permission
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return \SineMacula\Laravel\Authorization\Models\Permission
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownPermissionException
     */
    private static function permissionFor(Role $role, mixed $permission, ?ActingContext $actor = null): Permission
    {
        /** @var \SineMacula\Laravel\Authorization\Models\Permission $resolved */
        $resolved = GrantTarget::PERMISSION->resolve($permission, $role->guard, Reference::tenantOf($role) ?? new TenantChain);

        return $actor === null || \is_string($permission) ? $resolved : StoredRecords::of('permission', $resolved);
    }

    /**
     * Find the role the name answers under the guard, through the class
     * `authorization.models.role` configures.
     *
     * @param  string  $name
     * @param  string|null  $guard
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException
     */
    private static function lookup(string $name, ?string $guard = null): Role
    {
        $model = GuardScopedLookup::findForGuard(self::roleClass(), $name, $guard);

        if (!$model instanceof Role) {
            throw new UnknownRoleException($name);
        }

        return $model;
    }

    /**
     * Resolve a role: a name through the configured role class, under the given
     * guard or the package default; a model once it is known to be saved, so a
     * change never creates a role and an unsaved parent never clears one. A
     * model a delegated change edits is first read again as stored, a fresh
     * instance each try, discarding changes to it not saved, so the change is
     * weighed on, and writes, the row as stored, and a try the concurrency
     * protocol rolls back never leaves the next one a model it changed.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @param  string|null  $guard
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return \SineMacula\Laravel\Authorization\Models\Role
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnsavedRecordException
     */
    private static function resolve(Role|string $role, ?string $guard = null, ?ActingContext $actor = null): Role
    {
        if (!$role instanceof Role) {
            return self::lookup($role, $guard);
        }

        $model = RecordWriter::existing('role', $role);

        return $actor === null ? $model : StoredRecords::of('role', $model);
    }

    /**
     * Return the role class `authorization.models.role` configures.
     *
     * @return class-string<\SineMacula\Laravel\Authorization\Models\Role>
     */
    private static function roleClass(): string
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> */
        return ModelClasses::get('role');
    }
}
