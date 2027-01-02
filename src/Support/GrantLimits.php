<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use Illuminate\Database\Eloquent\Relations\Relation;
use SineMacula\Laravel\Authorization\Administration\ProspectiveGrantee;
use SineMacula\Laravel\Authorization\Contracts\AuthorizableMachine;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Exceptions\RoleGrantLimitException;
use SineMacula\Laravel\Authorization\Models\Role;

/**
 * The limits a declared role puts on where it is granted and to whom (see
 * `RoleDefinition`), weighed on every grant and activation of it, trusted or
 * delegated, and by the sync before it sets a limit.
 *
 * A placement is decided by the tenant the grant is made in: platform-wide is
 * none, and a tenant at the top of the tree is one the bound tree gives no
 * ancestors. A grantee is no machine when its type resolves, through the morph
 * map, to a class that does not implement `AuthorizableMachine`; a type that
 * resolves to no class is refused, since its kind cannot be told.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class GrantLimits
{
    /**
     * Return why the limits refuse a grant to the grantee in the tenant, or
     * null when they allow it; no limit, null, allows anything.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantPlacement|null  $placement
     * @param  \SineMacula\Laravel\Authorization\Enums\GranteeKind|null  $grantees
     * @param  \SineMacula\Laravel\Authorization\Administration\ProspectiveGrantee|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    public static function refusal(?GrantPlacement $placement, ?GranteeKind $grantees, ProspectiveGrantee|Reference $grantee, ?Reference $tenant): ?DecisionReason
    {
        return match (true) {
            !self::isPlaced($placement, $tenant)                                         => DecisionReason::ADMINISTRATION_PLACEMENT,
            $grantees === GranteeKind::NON_MACHINE && !self::isNoMachine($grantee->type) => DecisionReason::ADMINISTRATION_GRANTEE,
            default                                                                      => null,
        };
    }

    /**
     * Refuse any grant of a role the limits of its row as stored do not allow,
     * never those of the model in hand, read on the write connection under a
     * shared lock, so a sync changing them waits for the grant; a grant of
     * anything else is passed over.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  array<array{\Illuminate\Database\Eloquent\Model, \SineMacula\Laravel\Authorization\Support\GrantScope}>  $grants
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\RoleGrantLimitException
     */
    public static function assert(Reference $grantee, array $grants): void
    {
        $roles = \array_values(\array_filter($grants, static fn (array $grant): bool => $grant[0] instanceof Role));

        if ($roles === []) {
            return;
        }

        $model  = $roles[0][0];
        $stored = $model->newQueryWithoutScopes()
            ->useWritePdo()
            ->whereKey(\array_map(static fn (array $grant): mixed => $grant[0]->getKey(), $roles))
            ->sharedLock()
            ->get([$model->getKeyName(), 'placement', 'grantees'])
            ->keyBy($model->getKeyName())
            ->all();

        foreach ($roles as [$role, $scope]) {
            /** @var \SineMacula\Laravel\Authorization\Models\Role $role */
            /** @var \SineMacula\Laravel\Authorization\Models\Role|null $row */
            $row    = $stored[$role->id] ?? null;
            $reason = self::refusal($row?->placement, $row?->grantees, $grantee, $scope->tenant);

            if ($reason !== null) {
                throw new RoleGrantLimitException($reason, $role->name, $row?->placement);
            }
        }
    }

    /**
     * Return why the role's own limits refuse a grant to the grantee in the
     * tenant, or null when they allow it.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Administration\ProspectiveGrantee|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    public static function refusalOf(Role $role, ProspectiveGrantee|Reference $grantee, ?Reference $tenant): ?DecisionReason
    {
        return self::refusal($role->placement, $role->grantees, $grantee, $tenant);
    }

    /**
     * Determine whether a grant in the tenant is where the placement allows.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantPlacement|null  $placement
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return bool
     */
    private static function isPlaced(?GrantPlacement $placement, ?Reference $tenant): bool
    {
        return match ($placement) {
            null, GrantPlacement::ANY   => true,
            GrantPlacement::PLATFORM    => $tenant === null,
            GrantPlacement::TENANT      => $tenant !== null,
            GrantPlacement::ROOT_TENANT => $tenant !== null && TenantChain::tree()->ancestors($tenant) === [],
        };
    }

    /**
     * Determine whether the grantee's type resolves to a class that is no
     * machine.
     *
     * @param  string  $type
     * @return bool
     */
    private static function isNoMachine(string $type): bool
    {
        $class = Relation::getMorphedModel($type) ?? $type;

        return \class_exists($class) && !\is_a($class, AuthorizableMachine::class, true);
    }
}
