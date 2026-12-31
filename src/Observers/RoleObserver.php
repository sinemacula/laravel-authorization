<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Observers;

use Illuminate\Database\Eloquent\Builder;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Events\Role\Created as RoleCreated;
use SineMacula\Laravel\Authorization\Events\Role\Deleted as RoleDeleted;
use SineMacula\Laravel\Authorization\Events\Role\Updated as RoleUpdated;
use SineMacula\Laravel\Authorization\Exceptions\ReservedRoleNameException;
use SineMacula\Laravel\Authorization\Exceptions\RoleHasChildrenException;
use SineMacula\Laravel\Authorization\Exceptions\RoleHierarchyCycleException;
use SineMacula\Laravel\Authorization\Exclusions\Support\ExclusionGuard;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Observers\Support\RecordChanges;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\Support\CatalogueKeys;
use SineMacula\Laravel\Authorization\Services\Support\RoleVersions;
use SineMacula\Laravel\Authorization\Support\InlinePolicies;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\RecordOwner;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\RoleParity;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Row-lifecycle observer for the `Role` model.
 *
 * Translates Eloquent's native `saving` / `updating` / `created` / `updated` /
 * `deleting` / `deleted` events into the package's typed record events,
 * enforces the tenant-columns both-or-neither invariant and the reserved system
 * role names on save, and guards against hierarchy cycles, and a parent that
 * would leave someone holding both roles of a declared pair, before a
 * `parent_id` change is persisted. System-protection hooks (`deleting`,
 * `updating` guard, `saved` bypass reset) live in
 * `HasSystemProtection::bootHasSystemProtection()` and run independently of
 * this observer.
 *
 * The events are snapshots of plain values, dispatched once the write commits
 * on the package's connection, and carry the operation the write belongs to:
 * the management service call that made it, with its actor, or a write of its
 * own with no actor. A delete reads, before the row goes, every grantee that
 * held the role and every permission it carried.
 *
 * Registered via `#[ObservedBy(RoleObserver::class)]` on the `Role` model.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class RoleObserver
{
    /**
     * Enforce the owner rules (see `RecordOwner`), the reserved system role
     * names, parity with the parent, children and permissions (see
     * `RoleParity`), the hierarchy cycle-detection guard and, for a parent
     * changed, the pairs of mutually exclusive roles (see `ExclusionGuard`)
     * before any persistence.
     *
     * A version set on the model is discarded first, before Eloquent asks
     * whether the model is dirty, so one set alone writes nothing.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidTenantColumnsException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\OwnerChangedException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\OwnerMismatchException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\ParentGuardMismatchException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\GuardMismatchException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\ReservedRoleNameException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleHierarchyCycleException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleExclusionConflictException
     * @throws \UnexpectedValueException
     */
    public function saving(Role $role): void
    {
        self::discardVersion($role);

        RecordOwner::assertValid($role, 'role');
        $this->assertNoSystemRoleNameIsShared($role);
        $this->assertParity($role);

        if ($role->parent_id === null) {
            return;
        }

        $this->assertNoHierarchyCycle($role);

        ExclusionGuard::assertParent($role);
    }

    /**
     * Keep the catalogue key to the sync (see `CatalogueKeys`), here rather
     * than on save so an increment is checked too, discard a version set since
     * the save began or before an increment, and capture the changed fields'
     * values before the update, so the paired `updated` hook can report a
     * complete before/after diff.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException
     */
    public function updating(Role $role): void
    {
        CatalogueKeys::assertKept($role);
        self::discardVersion($role);

        RecordChanges::capture($role);
    }

    /**
     * Leave the catalogue key off a copy of the role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     */
    public function replicating(Role $role): void
    {
        $role->setAttribute('catalogue_key', null);
    }

    /**
     * Refuse a catalogue key the sync did not give, and start the role at its
     * first version, its key set even when null, so the created model says
     * whether it has one.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException
     */
    public function creating(Role $role): void
    {
        CatalogueKeys::assertAssigned($role);

        $role->setAttribute('version', 1);
        $role->setAttribute('catalogue_key', $role->getAttribute('catalogue_key'));
    }

    /**
     * Report the role created.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     */
    public function created(Role $role): void
    {
        OperationScope::dispatch(new RoleCreated(
            OperationScope::current($role),
            Reference::of($role),
            $role->name,
            $role->guard,
            Reference::tenantOf($role),
            $role->getAttribute('is_system') === true,
        ));
    }

    /**
     * Raise the role's version and report the role updated, with the
     * before/after diff captured in the paired `updating` hook.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     */
    public function updated(Role $role): void
    {
        RoleVersions::raise($role);

        OperationScope::dispatch(new RoleUpdated(
            OperationScope::current($role),
            Reference::of($role),
            $role->name,
            $role->guard,
            Reference::tenantOf($role),
            RecordChanges::diff($role),
        ));
    }

    /**
     * Refuse to delete a role with children, then read, before the row goes,
     * every grantee that holds the role and every permission it carries, which
     * the delete takes with it.
     *
     * The children are read outside the tenant scope, so a child the current
     * tenant cannot see still holds the delete back.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleHasChildrenException
     */
    public function deleting(Role $role): void
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $roleClass */
        $roleClass = ModelClasses::get('role');

        /** @var list<string> $children */
        $children = $roleClass::query()->withoutGlobalScope(TenantScope::class)->where('parent_id', $role->id)->orderBy('name')->pluck('name')->all();

        if ($children !== []) {
            throw new RoleHasChildrenException($role->name, $children);
        }

        RecordChanges::hold($role, [
            'grantees'    => GrantTarget::ROLE->holders(Reference::of($role)->id),
            'permissions' => RecordChanges::linked($role->permissions()),
        ]);
    }

    /**
     * Report the role deleted, with the grantees and permissions read in the
     * paired `deleting` hook, and detach the policies attached to it, each
     * reported as detached. The role is a grantee of its policies, a morph with
     * no foreign key, so the delete does not take those rows with it. With no
     * grant service bound, the delete throws rather than leaving them silently.
     * A soft delete keeps them, so a restored role has its policies again, and
     * raises the version, since the row is still there to be changed.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \LogicException
     * @throws \Throwable
     */
    public function deleted(Role $role): void
    {
        if (InlinePolicies::isDeletedForGood($role)) {
            $grants = GrantService::instance() ?? throw new \LogicException('The authorization grant service is not bound; register the package\'s service provider.');

            $grants->revokeDeleted(Reference::of($role));
        } else {
            RoleVersions::raise($role);
        }

        /** @var array{grantees?: list<\SineMacula\Laravel\Authorization\Support\Reference>, permissions?: list<\SineMacula\Laravel\Authorization\Support\Reference>} $held */
        $held = RecordChanges::release($role);

        OperationScope::dispatch(new RoleDeleted(
            OperationScope::current($role),
            Reference::of($role),
            $role->name,
            $role->guard,
            Reference::tenantOf($role),
            $held['grantees']    ?? [],
            $held['permissions'] ?? [],
        ));
    }

    /**
     * Refuse a parent the role cannot sit under, one naming half a tenant
     * included when the parent changes, and, when the role's guard changes, a
     * child or permission it no longer suits, passing over one naming half a
     * tenant, which applies nowhere.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidTenantColumnsException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\OwnerMismatchException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\ParentGuardMismatchException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\GuardMismatchException
     */
    private function assertParity(Role $role): void
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $roleClass */
        $roleClass = ModelClasses::get('role');
        $query     = $roleClass::query()->withoutGlobalScope(TenantScope::class);
        $parent    = $role->parent_id === null || !$role->isDirty(['parent_id', 'guard']) ? null : (clone $query)->find($role->parent_id);

        // The parent is linked only when it changes; when only the guard does,
        // a parent naming half a tenant applies nowhere and is passed over, as
        // are such children and permissions below.
        if ($parent instanceof Role) {
            RoleParity::assertUnder($role, $parent, $role->isDirty('parent_id'));
        }

        if (!$role->exists || !$role->isDirty('guard')) {
            return;
        }

        foreach ($query->where('parent_id', $role->id)->get() as $child) {
            RoleParity::assertUnder($child, $role, false);
        }

        // Every permission the role carries, an expired grant included, since a
        // re-armed grant keeps its row.
        /** @var list<string> $permissions */
        $permissions = $role->permissions()->newPivotQuery()->pluck('permission_id')->all();

        /** @var list<\SineMacula\Laravel\Authorization\Models\Permission> $carried */
        $carried = GrantTarget::PERMISSION->find($permissions);

        foreach ($carried as $permission) {
            RoleParity::assertCarries($role, $permission, false);
        }
    }

    /**
     * Refuse a tenant role that shares its name with a platform system role
     * under a guard both answer, and a platform system role whose name a tenant
     * role already holds.
     *
     * A check by name matches any held role of that name, so a tenant's role
     * named after a platform system role would pass every name check written
     * for the system role. Two guards both answer when they are equal or either
     * row is guard-agnostic. The check runs only when one of the columns it
     * reads changes.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\ReservedRoleNameException
     */
    private function assertNoSystemRoleNameIsShared(Role $role): void
    {
        $isTenantOwned = $role->tenant_type !== null;

        if (!$role->isDirty(['name', 'guard', 'tenant_type', 'tenant_id', 'is_system']) || (!$isTenantOwned && !$role->is_system)) {
            return;
        }

        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $roleClass */
        $roleClass = ModelClasses::get('role');
        $guard     = $role->guard;

        // @phpstan-ignore staticMethod.dynamicCall
        $shared = $roleClass::query()
            ->withoutGlobalScopes()
            ->where('name', $role->name)
            ->when($role->exists, static fn (Builder $query) => $query->whereKeyNot($role->getKey()))
            ->when(
                $isTenantOwned,
                static fn (Builder $query) => TenantChain::whereNullTenant($query, 'tenant_type', 'tenant_id')->where('is_system', true),
                static fn (Builder $query) => $query->whereNotNull('tenant_type'),
            )
            ->when($guard !== null, static fn (Builder $query) => $query->where(static fn (Builder $inner) => $inner->where('guard', $guard)->orWhereNull('guard')))
            ->exists();

        if ($shared) {
            throw new ReservedRoleNameException($role->name);
        }
    }

    /**
     * Guard the saving role against hierarchy cycles when its parent changes.
     *
     * Walks up from the proposed parent, locking each ancestor for update and
     * reading it outside the tenant scope, until the chain ends. Reaching the
     * role itself means the parent is the role or one of its descendants; a
     * chain that loops without reaching the role is corrupt. Both are refused.
     * Inside the role service's transaction, which has locked the role and the
     * parent first, the locks hold until commit, so two concurrent
     * re-parentings cannot close a cycle between them, and a cycle through
     * another tenant's role is seen.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleHierarchyCycleException
     */
    private function assertNoHierarchyCycle(Role $role): void
    {
        if (!$role->isDirty('parent_id')) {
            return;
        }

        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $roleClass */
        $roleClass = ModelClasses::get('role');
        $current   = $role->parent_id;
        $parent    = null;
        $visited   = [];

        while ($current !== null) {
            if ($current === $role->getKey() || isset($visited[$current])) {
                throw new RoleHierarchyCycleException(roleName: $role->name, proposedParentName: $parent ?? $role->name);
            }

            $visited[$current] = true;

            /** @var \SineMacula\Laravel\Authorization\Models\Role|null $ancestor */
            $ancestor = $roleClass::query()->withoutGlobalScope(TenantScope::class)->whereKey($current)->lockForUpdate()->first();
            $parent ??= $ancestor?->name;
            $current = $ancestor?->parent_id;
        }
    }

    /**
     * Discard a version set on a stored role, which only a change raises.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return void
     */
    private static function discardVersion(Role $role): void
    {
        if (!$role->exists || !$role->isDirty('version')) {
            return;
        }

        $role->setAttribute('version', $role->getRawOriginal('version'));
    }
}
