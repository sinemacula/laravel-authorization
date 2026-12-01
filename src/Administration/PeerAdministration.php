<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use Illuminate\Contracts\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Config\RankConfigValidator;
use SineMacula\Laravel\Authorization\Contracts\SupportsRoles;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\SubjectGrants;

/**
 * The one exception to strict seniority: a grant or revocation of a role listed
 * under `authorization.rank.peer_managed_roles`, by an actor holding that role,
 * passes the rank rule at equal rank (see `OperationConstraints`).
 *
 * The role must be, as stored, a platform role (no owning tenant) whose name
 * and guard match an entry exactly, so a role a tenant defines under the same
 * name never qualifies. The actor must hold that role row itself by an ordinary
 * live grant, never a break-glass activation, in the grant's tenant and
 * application, through its principal or the identity granting to it, read on
 * the write connection. Anything that cannot be read never qualifies.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class PeerAdministration
{
    /** @var list<string> The operations the exception covers. */
    private const array ACTIONS = [PackagePermissions::ROLE_GRANT, PackagePermissions::ROLE_REVOKE];

    /**
     * Determine whether the operation grants or revokes a listed platform role
     * the actor holds in the grant's tenant and application.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Subject  $actor
     * @return bool
     */
    public static function isPeerManaged(OperationResource $operation, OperationChange $change, Subject $actor): bool
    {
        $role = $change->target;

        if (!\in_array($operation->action, self::ACTIONS, true) || !$role instanceof Role) {
            return false;
        }

        return self::isListed($role) && self::holds($actor, $role, $operation->tenant, $change->scope->application);
    }

    /**
     * Determine whether the role's stored row is a platform role whose name and
     * guard match a listed entry.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return bool
     */
    private static function isListed(Role $role): bool
    {
        $listed = RankConfigValidator::peerManagedRoles();

        if ($listed === []) {
            return false;
        }

        return $role->newQuery()->withoutGlobalScopes()->useWritePdo()
            ->whereKey($role->getKey())
            ->whereNull($role->qualifyColumn('tenant_type'))
            ->whereNull($role->qualifyColumn('tenant_id'))
            ->where(static function (Builder $query) use ($listed, $role): void {
                foreach ($listed as $entry) {
                    $query->orWhere(static fn (Builder $match): Builder => $match
                        ->where($role->qualifyColumn('name'), $entry['name'])
                        ->where($role->qualifyColumn('guard'), $entry['guard']));
                }
            })
            ->exists();
    }

    /**
     * Determine whether the actor holds the role by an ordinary live grant in
     * the tenant, or at platform scope for none, and the application.
     *
     * @param  \SineMacula\Laravel\Authorization\Subject  $actor
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  string|null  $application
     * @return bool
     */
    private static function holds(Subject $actor, Role $role, ?Reference $tenant, ?string $application): bool
    {
        $scope    = $tenant === null ? AuthorizationScope::platform($application) : AuthorizationScope::tenant($tenant, $application);
        $identity = SubjectGrants::grantingIdentity($actor);
        $sides    = $identity === null ? [$actor->subject] : [$actor->subject, $identity];

        return $scope->within(static function () use ($sides, $role): bool {
            foreach ($sides as $side) {
                if (self::holdsAs($side, $role)) {
                    return true;
                }
            }

            return false;
        });
    }

    /**
     * Determine whether the side holds the role by an ordinary live grant in
     * the scope in place; a side whose roles cannot be read holds none.
     *
     * @param  object  $side
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return bool
     */
    private static function holdsAs(object $side, Role $role): bool
    {
        if (!$side instanceof SupportsRoles || !\method_exists($side, 'roles')) {
            return false;
        }

        // @phpstan-ignore method.notFound
        return $side->roles()->useWritePdo()->whereKey($role->getKey())->wherePivotNull(BreakGlassActivations::ACTIVATION)->exists();
    }
}
