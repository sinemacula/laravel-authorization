<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\AdministeredScope;
use SineMacula\Laravel\Authorization\AuthorizationManager;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage;
use SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome;
use SineMacula\Laravel\Authorization\Evaluation\TraceEntry;
use SineMacula\Laravel\Authorization\Exceptions\AuthorizationException;
use SineMacula\Laravel\Authorization\Exceptions\GuardrailException;
use SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Messages;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Who may change the guardrails of a scope: only an acting subject that holds
 * `authorization:guardrail.manage` from above it.
 *
 * The right is decided through `check()`, the one decision path, as the acting
 * context's subject, with its session and caps, so it is held effectively:
 * every deny, boundary and session cap that applies to the actor counts, and an
 * inactive actor holds nothing. The guardrails never count: a check of exactly
 * `authorization:guardrail.manage` is exempt from the guardrail stage, so no
 * guardrail, one that does not allow the permission or cannot be read included,
 * ever keeps an actor from changing the guardrails, its own removal included.
 * It is decided in the scope above the one changed, so only a grant whose reach
 * covers that scope from above it counts:
 *
 * - for a tenant's guardrail, just below the tenant's parent in the tenant
 *   tree, so a grant held at an ancestor counts only when it reaches the
 *   tenants below it, a platform-wide grant counts, and one held within the
 *   tenant itself never does; a tenant with no parent is changed from the
 *   platform;
 * - for a platform guardrail, at platform scope, where only a platform-wide
 *   grant counts.
 *
 * The decision keeps the request's application, and is recorded and reported
 * like any other. The guardrail service asks inside the change's transaction,
 * before anything is read or written. An actor refused is refused with
 * `GuardrailException`, its reason `not_permitted`; with no authorization
 * manager bound, every actor is refused. An actor someone is impersonating is
 * refused as `administration.impersonating`, with `AuthorizationException`,
 * unless `authorization:administration.impersonated` is also allowed it in the
 * same scope.
 *
 * A tenant's guardrail caps the tenant and every tenant below it, and a
 * platform guardrail every tenant, so removing one reaches that whole subtree.
 * A removal is therefore weighed across it by the administered-scope rule (see
 * `Administration\AdministeredScope`): both rights, decided from above as
 * before, are refused when anything that denies or caps the actor anywhere in
 * the tenant's subtree, or anywhere for the platform, could limit them, a
 * conditional deny or one held for any application included, read as stored
 * (see `Administration\PossessionLimits`), the guardrails never counting
 * against `authorization:guardrail.manage`. A guardrail set only adds a cap, so
 * it narrows, and is decided from above alone.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class GuardrailAuthority
{
    /**
     * Refuse the actor unless it may change the guardrails of the tenant, or of
     * the platform when the tenant is null: from above the scope, and, for a
     * change that is not narrowing, across the scope's whole reach. The change
     * is refused with `InsufficientAuthenticationException`, naming every unmet
     * requirement, only when nothing else refuses it, so a step-up always lets
     * it through.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext  $actor
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  bool  $isNarrowing
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\GuardrailException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException
     */
    public static function assertPermitted(ActingContext $actor, ?Reference $tenant, bool $isNarrowing = false): void
    {
        $reach   = $isNarrowing ? null : new GrantScope($tenant);
        $managed = AuthorizationManager::instance() === null ? null : self::decide($actor, $tenant, PackagePermissions::GUARDRAIL_MANAGE, $reach);

        if ($managed === null || self::isRefusedOtherwise($managed)) {
            throw GuardrailException::notPermitted($actor->principal(), $tenant);
        }

        $impersonated = $actor->isImpersonating() ? self::decide($actor, $tenant, PackagePermissions::ADMINISTRATION_IMPERSONATED, $reach) : null;

        if ($impersonated !== null && self::isRefusedOtherwise($impersonated)) {
            throw self::impersonating($impersonated);
        }

        $stepUps = \array_values(\array_filter([$managed, $impersonated], static fn (?Decision $decision): bool => $decision !== null && !$decision->isAllowed()));

        if ($stepUps !== []) {
            $requirements = \array_merge(...\array_map(static fn (Decision $decision): array => $decision->requirements, $stepUps));

            throw InsufficientAuthenticationException::translated($requirements, Messages::translator(), $stepUps[0]);
        }
    }

    /**
     * Determine whether the decision refuses the change for anything but an
     * unmet authentication requirement, which a step-up cannot answer.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Decision  $decision
     * @return bool
     */
    private static function isRefusedOtherwise(Decision $decision): bool
    {
        return !$decision->isAllowed() && $decision->reason !== DecisionReason::INSUFFICIENT_AUTHENTICATION;
    }

    /**
     * Return the refusal of a change made while impersonating, carrying the
     * decision that did not allow it, with the refusal's step added.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Decision  $impersonated
     * @return \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     */
    private static function impersonating(Decision $impersonated): AuthorizationException
    {
        $step = new TraceEntry(DecisionStage::ADMINISTRATION, TraceOutcome::REFUSED, cap: DecisionReason::ADMINISTRATION_IMPERSONATING->value);

        return ActingContext::refusal(Decision::deny(DecisionReason::ADMINISTRATION_IMPERSONATING, DecisionStage::ADMINISTRATION, [], [...$impersonated->trace, $step]));
    }

    /**
     * Decide the action as the actor from above the tenant, or at platform
     * scope for the platform, and, given the reach the change has, refuse it as
     * `administration.scope` when anything anywhere in the reach could limit
     * the action.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext  $actor
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope|null  $reach
     * @return \SineMacula\Laravel\Authorization\Evaluation\Decision
     */
    private static function decide(ActingContext $actor, ?Reference $tenant, string $action, ?GrantScope $reach): Decision
    {
        $parent = $tenant === null ? null : TenantChain::tree()->ancestors($tenant)[0] ?? null;

        return TenantScope::within($parent, TenantScope::currentApplication(), static fn (): Decision => self::across($actor, $action, $reach), $parent !== null);
    }

    /**
     * Decide the action as the actor in the scope in place, then, when it is
     * allowed and a reach is given, refuse it as `administration.scope`, after
     * the trace of the allow, when anything that denies or caps the actor
     * anywhere in the reach could limit it.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext  $actor
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope|null  $reach
     * @return \SineMacula\Laravel\Authorization\Evaluation\Decision
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     */
    private static function across(ActingContext $actor, string $action, ?GrantScope $reach): Decision
    {
        $decision = $actor->decide($action);

        // One that only needs a step-up is weighed too, so a step-up is asked for only when it lets the change through.
        if ($reach === null || self::isRefusedOtherwise($decision) || !AdministeredScope::isLimited($action, $reach, $actor->furtherChecks())) {
            return $decision;
        }

        $step = new TraceEntry(DecisionStage::ADMINISTRATION, TraceOutcome::REFUSED, cap: DecisionReason::ADMINISTRATION_SCOPE->value);

        return Decision::deny(DecisionReason::ADMINISTRATION_SCOPE, DecisionStage::ADMINISTRATION, [], [...$decision->trace, $step]);
    }
}
