<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\GrantLimits;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\ResourceReference;

/**
 * The administration stage of a decision: the constraints of the administration
 * operation a check is about, weighed after the allow, inside the one decision
 * path, so they can only refuse what the allow permitted, and a screen asking
 * the same check gets the same refusal.
 *
 * The stage applies to a check of an administration action on an operation
 * resource of that action (see `OperationResource`), but never to a grantable
 * descriptor (see `OperationResource::isDescriptor()`); any other check passes
 * it untouched. The action's own decision is made in the tenant of the row the
 * change edits (see `ResourceScope`), so an actor whose authority for the
 * action reaches that tenant, from a parent with authority over its subtree or
 * from the platform, changes the row from its own context, and one whose
 * authority does not reach it is refused before the stage. The stage's
 * constraints are then weighed in order, the first that fails refusing with its
 * reason at the `administration` stage, the trace naming it. A further check a
 * constraint needs is decided as the actor, through every stage up to the allow
 * (see `FurtherChecks`):
 *
 * 1. an operation made while impersonating is refused as
 *    `administration.impersonating`, unless the subject is also allowed
 *    `authorization:administration.impersonated` on the same operation, and,
 *    for a change to a subject that may widen authority, across its whole reach
 *    as its action is (see `AdministeredScope::isAllowedAcross()`);
 * 2. an operation on a subject, a principal or an identity (a grant, a
 *    revocation, an attachment, a detach, a boundary set or removal), is
 *    weighed by the constraints of a change to a subject, listed below;
 * 3. any other operation, a change to a definition or to a role's permissions,
 *    policies or parent, is weighed by the owner rule and by what it changes,
 *    and a change to a resource's policies by what it changes alone, which the
 *    owner rule never weighs (see `DefinitionConstraints`).
 *
 * A grant or break-glass activation of a role is first refused as
 * `administration.placement` or `administration.grantee` where, or to a
 * grantee, the role's declared limits do not allow (see `GrantLimits`).
 *
 * A break-glass activation or its end is weighed by the scope rule alone:
 * holding the right across the reach is the gate, so neither rank, self nor
 * what the role hands out is weighed, while denies, boundaries, guardrails and
 * caps still apply to what the activated role grants.
 *
 * The constraints of a change to a subject, in order:
 *
 * - **scope**: a change that may widen authority is refused as
 *   `administration.scope` unless the actor administers its whole reach (see
 *   `AdministeredScope`): its action decided again in the grant's tenant,
 *   standing just below it for a grant that reaches the tenants below, so only
 *   authority that itself reaches below counts, or at platform scope for a
 *   platform-wide grant, and in the grant's application, so a grant to every
 *   application needs authority in every application; and, for a reach wider
 *   than its node, nothing that denies or caps the actor anywhere in it could
 *   limit the action;
 * - **rank**: unless the grantee is the actor, the actor, ranked in the grant's
 *   own tenant and application, must be strictly senior to the most senior rank
 *   the grantee holds anywhere the change reaches, and to the rank a role grant
 *   would give it, or the change is refused as `administration.rank`, or
 *   `administration.rank_uncomparable` when either side's rank, or the reach,
 *   cannot be read (see `RankComparison`); a change that changes nothing
 *   included, so the refusal never depends on what the grantee holds; equal
 *   rank passes only for a grant or revocation of a role listed under
 *   `authorization.rank.peer_managed_roles` that the actor holds (see
 *   `PeerAdministration`);
 * - **self**: a change to the actor itself, its principal or its identity, that
 *   may widen authority is refused as `administration.self` unless
 *   `authorization:administration.self` is also allowed on the operation, at
 *   its node and across its whole reach by the rule its action is weighed by,
 *   so a self right denied or limited in any tenant the change reaches refuses
 *   it;
 * - a change that can only narrow (see `Narrowing`) is then allowed;
 * - **possession**: a direct grant of a permission must be provably held by the
 *   actor across its reach and lifetime, or explicitly grantable there (see
 *   `Possession`), or it is refused as `administration.not_grantable` or
 *   `administration.unprovable`;
 * - **roles**: a role grant hands out the role's whole authority, every
 *   permission and policy it and its ancestors carry, and every allow of a
 *   resource policy in the grant's reach that names it or an ancestor (see
 *   `RoleAuthority`), each by its own route, its rank, as stored, counting as
 *   the grantee's; what cannot be read whole is unprovable;
 * - **policies**: a policy attachment needs the policy route, containment or
 *   `authorization:policy.grantable` on the digest of the policy's stored
 *   document (see `PolicyRoute`); a service hands the stage the role or policy
 *   as stored (see `StoredRecords`), so the model in hand never stands in for
 *   the row;
 * - **boundaries**: a boundary that only adds or tightens a cap narrows (see
 *   `Narrowing`); one that replaces a boundary with a wider one, or a removal,
 *   cannot be bounded in general, so it is refused as
 *   `administration.unprovable` unless the actor is also allowed
 *   `authorization:administration.unbounded` on the same operation, at its node
 *   and across its whole reach;
 * - every other change that may widen authority, a detach of a denying policy
 *   included, is refused as `administration.unprovable`.
 *
 * The owner rule (see `OwnerConstraint`) governs definitions and what a role
 * carries, its permissions, policies and parent, never a resource policy's
 * attachment or a grant row: who may change a grant row is the administered
 * scope alone.
 *
 * An allow that passes records one satisfied step at the stage.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class OperationConstraints
{
    /**
     * Weigh the constraints of the operation the check is about, when the
     * decision allowed an administration action on an operation resource of
     * that action, deciding any further check they need through the checks;
     * return any other decision as it is. A decision weighed carries, allowed
     * or refused, every authentication requirement its further checks read, and
     * is reused no longer than any of them stays met.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Decision  $decision
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference|null  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Decision
     */
    public static function weigh(Decision $decision, string $action, ?ResourceReference $resource, FurtherChecks $checks): Decision
    {
        if (!self::isWeighed($decision, $action, $resource)) {
            return $decision;
        }

        $operation = $resource->source;

        return $checks->concluded($decision, static fn (FurtherChecks $checks): ?DecisionReason => self::refusal($operation, $resource, $checks));
    }

    /**
     * Determine whether the stage weighs the decision: it allowed, or would
     * allow once an authentication requirement is met, an administration action
     * on an operation resource of that action, other than a grantable
     * descriptor.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Decision  $decision
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference|null  $resource
     * @return bool
     *
     * @phpstan-assert-if-true !null $resource
     * @phpstan-assert-if-true \SineMacula\Laravel\Authorization\Administration\OperationResource $resource->source
     */
    private static function isWeighed(Decision $decision, string $action, ?ResourceReference $resource): bool
    {
        $operation = $resource?->source;
        $applies   = $operation instanceof OperationResource && $operation->action === $action && !$operation->isDescriptor();

        return $applies && ($decision->isAllowed() || $decision->reason === DecisionReason::INSUFFICIENT_AUTHENTICATION);
    }

    /**
     * Return the reason the first constraint that fails refuses the operation,
     * or null when every one holds.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function refusal(OperationResource $operation, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        $change = OperationGrantee::isSubject($operation) ? $operation->change : null;

        if ($operation->impersonator !== null && !self::isImpersonable($operation, $change, $resource, $checks)) {
            return DecisionReason::ADMINISTRATION_IMPERSONATING;
        }

        if ($change === null) {
            return DefinitionConstraints::refusal($operation, $resource, $checks);
        }

        $breakGlass   = [PackagePermissions::BREAK_GLASS_ACTIVATE, PackagePermissions::BREAK_GLASS_GRANT, PackagePermissions::BREAK_GLASS_REVOKE];
        $isBreakGlass = \in_array($operation->action, $breakGlass, true);

        return self::limits($operation, $change)
            ?? self::scope($operation, $change, $resource, $checks)
            ?? ($isBreakGlass ? null : self::rank($operation, $change, $resource, $checks) ?? self::widening($operation, $change, $resource, $checks));
    }

    /**
     * Return `administration.placement` or `administration.grantee` when a
     * grant or break-glass activation of a role is made where, or to a grantee,
     * the role's declared limits do not allow (see `GrantLimits`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function limits(OperationResource $operation, OperationChange $change): ?DecisionReason
    {
        $grants = [PackagePermissions::ROLE_GRANT, PackagePermissions::BREAK_GLASS_ACTIVATE, PackagePermissions::BREAK_GLASS_GRANT];
        $role   = $change->target;

        return \in_array($operation->action, $grants, true) && $role instanceof Role ? GrantLimits::refusalOf($role, $change->grantee, $change->scope->tenant) : null;
    }

    /**
     * Determine whether the subject is allowed
     * `authorization:administration.impersonated` on the operation: at its
     * node, and, for a change to a subject that may widen authority, across its
     * whole reach (see `AdministeredScope::isAllowedAcross()`); a change to a
     * definition is weighed across its reach by the impact check (see
     * `Impact`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange|null  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return bool
     */
    private static function isImpersonable(OperationResource $operation, ?OperationChange $change, ResourceReference $resource, FurtherChecks $checks): bool
    {
        if ($change === null || $operation->isNarrowing) {
            return $checks->decide(PackagePermissions::ADMINISTRATION_IMPERSONATED, $resource)->isAllowed();
        }

        return AdministeredScope::isAllowedAcross(PackagePermissions::ADMINISTRATION_IMPERSONATED, $resource, $change->scope, $checks);
    }

    /**
     * Return `administration.scope` when the actor does not administer the
     * whole reach of a change that may widen authority (see
     * `AdministeredScope`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function scope(OperationResource $operation, OperationChange $change, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        return $operation->isNarrowing ? null : AdministeredScope::refusal($operation, $resource, $change->scope, $checks);
    }

    /**
     * Return `administration.rank_uncomparable` or `administration.rank` when
     * the actor is not strictly senior to the grantee, as the grant would leave
     * it, anywhere the change reaches, unless it is a peer-managed role's grant
     * or revocation at equal rank (see `PeerAdministration`); a change to the
     * actor itself is weighed by the self rule instead (see `self()`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function rank(OperationResource $operation, OperationChange $change, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        if (OperationGrantee::isSelf($operation, $checks->subject)) {
            return self::self($operation, $change, $resource, $checks);
        }

        if (!RankComparison::isEnabled()) {
            return null;
        }

        $ranks = self::ranks($operation, $change, $checks->subject);

        return match (true) {
            $ranks === null                                                                                     => DecisionReason::ADMINISTRATION_RANK_UNCOMPARABLE,
            $ranks[0] !== null      && $ranks[0] < $ranks[1]                                                    => null,
            $ranks[0] === $ranks[1] && PeerAdministration::isPeerManaged($operation, $change, $checks->subject) => null,
            default                                                                                             => DecisionReason::ADMINISTRATION_RANK,
        };
    }

    /**
     * Return the actor's rank, null for none, in the grant's own tenant and
     * application, and the most senior rank the grantee would hold anywhere the
     * change reaches, `PHP_INT_MAX` for none; or null when either side's rank,
     * or the reach, cannot be read. A role a sync grants is weighed on what the
     * grantee holds without the grants the same sync revokes.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Subject  $actor
     * @return array{int|null, int}|null
     */
    private static function ranks(OperationResource $operation, OperationChange $change, Subject $actor): ?array
    {
        $held = RankComparison::isComparable($actor) ? self::heldRank($change) : null;

        if ($held === null) {
            return null;
        }

        $granted = $operation->action === PackagePermissions::ROLE_GRANT && $change->target instanceof Role ? $change->target->rank : null;

        return [RankComparison::rankIn($actor, $operation->tenant, $change->scope->application), \min($held, $granted ?? \PHP_INT_MAX)];
    }

    /**
     * Return the most senior rank the grantee holds anywhere the change
     * reaches, `PHP_INT_MAX` for none, as one that does not exist yet has; or
     * null when it, or the reach, cannot be read.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @return int|null
     */
    private static function heldRank(OperationChange $change): ?int
    {
        if ($change->grantee instanceof ProspectiveGrantee) {
            return RankComparison::isComparableType($change->grantee->type) ? \PHP_INT_MAX : null;
        }

        $target = OperationGrantee::model($change->grantee);

        try {
            return $target !== null && RankComparison::isComparable($target) ? RankComparison::rankAcross($target, $change->scope, $change->revoked) ?? \PHP_INT_MAX : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Return `administration.self` when a change to the actor itself, which
     * this is, that may widen authority is not also allowed
     * `authorization:administration.self`, at its node and across its whole
     * reach, as its action is (see `AdministeredScope::isAllowedAcross()`): a
     * self right denied or limited in any tenant the change reaches refuses it.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function self(OperationResource $operation, OperationChange $change, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        $isRefused = !$operation->isNarrowing && !AdministeredScope::isAllowedAcross(PackagePermissions::ADMINISTRATION_SELF, $resource, $change->scope, $checks);

        return $isRefused ? DecisionReason::ADMINISTRATION_SELF : null;
    }

    /**
     * Return why a change that may widen authority is refused, by what it hands
     * out: a permission by the permission route (see `Possession`), a role by
     * the routes of its whole authority (see `RoleAuthority`), a policy by the
     * policy route (see `PolicyRoute`), a boundary replaced by a wider one or
     * removed by the further right `authorization:administration.unbounded`,
     * and anything else, a detach of a denying policy included, as unprovable;
     * null for a change that can only narrow.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function widening(OperationResource $operation, OperationChange $change, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        if ($operation->isNarrowing) {
            return null;
        }

        $target     = $change->target;
        $action     = $operation->action;
        $isBoundary = \in_array($action, [PackagePermissions::BOUNDARY_SET, PackagePermissions::BOUNDARY_REMOVE], true);

        return match (true) {
            $action === PackagePermissions::PERMISSION_GRANT && $target instanceof Permission => Possession::refusal($operation, $change, $target, $checks),
            $action === PackagePermissions::ROLE_GRANT       && $target instanceof Role       => self::roleGranted($operation, $change, $target, $checks),
            $action === PackagePermissions::POLICY_ATTACH    && $target instanceof Policy     => PolicyRoute::refusal($operation, $change, $target, $checks),
            $isBoundary                                                                       => self::unbounded($change, $resource, $checks),
            default                                                                           => DecisionReason::ADMINISTRATION_UNPROVABLE,
        };
    }

    /**
     * Return `administration.unprovable` unless the operation, a boundary
     * replaced by a wider one or removed, is also allowed
     * `authorization:administration.unbounded`, at its node and across its
     * whole reach (see `AdministeredScope::isAllowedAcross()`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference  $resource
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function unbounded(OperationChange $change, ResourceReference $resource, FurtherChecks $checks): ?DecisionReason
    {
        $isAllowed = AdministeredScope::isAllowedAcross(PackagePermissions::ADMINISTRATION_UNBOUNDED, $resource, $change->scope, $checks);

        return $isAllowed ? null : DecisionReason::ADMINISTRATION_UNPROVABLE;
    }

    /**
     * Return why granting the role is refused by the routes of its whole
     * authority, its ancestors' included, across the grant's reach and
     * lifetime, or null when every one passes; a chain that cannot be read
     * whole is unprovable.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationChange  $change
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Administration\FurtherChecks  $checks
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     */
    private static function roleGranted(OperationResource $operation, OperationChange $change, Role $role, FurtherChecks $checks): ?DecisionReason
    {
        $authority = RoleAuthority::of([$role->id], $change->scope);

        return $authority === null ? DecisionReason::ADMINISTRATION_UNPROVABLE : $authority->refusal($operation, $change, $checks);
    }
}
