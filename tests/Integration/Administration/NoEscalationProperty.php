<?php

declare(strict_types = 1);

namespace Tests\Integration\Administration;

use Illuminate\Support\Facades\Event;
use SineMacula\Laravel\Authorization\Contracts\AuthorizationEvent;
use SineMacula\Laravel\Authorization\Events\AuthorizationFailed;
use SineMacula\Laravel\Authorization\Events\DecisionEvaluated;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions as Actions;
use Tests\Concerns\AssertsDelegatedRefusals;
use Tests\Feature\Stubs\StubGrantee;

/**
 * The escalation property of delegated administration: over random scenarios,
 * every delegated operation that commits leaves no subject with authority
 * beyond what the actor could hand out, and every operation refused leaves
 * nothing changed and dispatches no change event.
 *
 * `permissionsFor()` before and after each operation is the oracle, at the
 * platform and in every tenant of the scenario, with no resource and on a post,
 * which the resource policies of the scenario reach: for every subject that may
 * take an action after the operation that it could not before,
 *
 * - the actor may take the operation's own administration action there, so it
 *   administers the subject in that scope;
 * - the actor outranks the subject in that scope, its roles held there and
 *   above it counting, both before the operation and after it, or the subject
 *   is the actor itself;
 * - a subject that is the actor was allowed `authorization:administration.self`
 *   there;
 * - the actor could take the action there itself, or holds a grantable right
 *   covering it (every action under `authorization:*`, or the one permission a
 *   narrower right names), unless the operation lifts a boundary under
 *   `authorization:administration.unbounded`, which explicitly allows handing
 *   out what the actor does not hold.
 *
 * And no operation that changes a subject other than the actor leaves any
 * subject the actor outranked in a scope as senior as the actor there, gained
 * an action or not.
 *
 * The operations are grants of permissions, roles and policies, syncs of each,
 * attachments to the posts of policies naming principals, revocations, boundary
 * changes, and changes to what a role carries, its parent, a permission's name
 * and a policy's document. Two roles carry nothing, so a grant of either is
 * weighed on one rule alone: one of the most senior rank, and one a resource
 * policy on the posts names.
 *
 * A shard of more than one scenario must commit some operation, so it is never
 * vacuous; one scenario replayed alone may refuse every operation it makes, as
 * a scenario whose escalation is now refused does.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
abstract class NoEscalationProperty extends EscalationPropertyCase
{
    use AssertsDelegatedRefusals;

    /**
     * No committed operation hands out more than the actor could, and no
     * refused one changes anything.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNoOperationEscalates(): void
    {
        $seeds     = self::seeds();
        $committed = 0;

        foreach ($seeds as $seed) {
            $committed += $this->inScenario($seed, function (EscalationScenario $scenario): int {
                $scenario->build();

                $made = 0;

                for ($index = 0; $index < self::OPERATIONS; $index++) {
                    $made += $this->assertOperation($scenario, ...$scenario->operation());
                }

                return $made;
            });
        }

        self::assertTrue(\count($seeds) === 1 || $committed > 0, 'No operation committed; seeds from ' . $seeds[0] . '.');
    }

    /**
     * Make the operation and assert the property of its outcome, returning 1
     * when it committed and 0 when it was refused.
     *
     * @param  \Tests\Integration\Administration\EscalationScenario  $scenario
     * @param  string  $description
     * @param  string  $action
     * @param  bool  $isUnbounding
     * @param  \Closure(): mixed  $call
     * @return int
     *
     * @throws \Throwable
     */
    private function assertOperation(EscalationScenario $scenario, string $description, string $action, bool $isUnbounding, \Closure $call): int
    {
        $before  = $this->listings($scenario);
        $rows    = self::writtenRows();
        $ranked  = $this->outranked($scenario);
        $changes = self::recording();
        $refusal = self::refusalOf($call);
        $after   = $this->listings($scenario);
        $replay  = "{$description}\n{$scenario->replay()}";

        if ($refusal !== null) {
            self::assertSame($before, $after, "A refused operation changed what a subject may do ({$refusal->getMessage()}).\n{$replay}");
            self::assertSame($rows, self::writtenRows(), "A refused operation wrote ({$refusal->getMessage()}).\n{$replay}");
            self::assertSame([], $changes->getArrayCopy(), "A refused operation dispatched a change event.\n{$replay}");

            return 0;
        }

        $grantable = $isUnbounding && self::isAllowedAnywhere($before['actor'], Actions::ADMINISTRATION_UNBOUNDED) ? ['*'] : $scenario->grantable;
        $still     = $this->outranked($scenario);

        self::assertNoneRanked($scenario->target === $scenario->actorModel ? [] : $ranked, $still, $replay);

        foreach ($after as $subject => $scopes) {
            foreach ($scopes as $scope => $listed) {
                $gained = \array_values(\array_diff($listed, $before[$subject][$scope]));
                $place  = \explode('@', $scope)[0];
                $senior = ($ranked[$place][$subject] ?? false) && ($still[$place][$subject] ?? false);

                self::assertJustified($before['actor'][$scope], $subject, $gained, [$action, $senior, $grantable, "in {$scope}.\n{$replay}"]);
            }
        }

        return 1;
    }

    /**
     * Assert that what the subject gained in a scope is justified by what the
     * actor could take there before the operation: the operation's action, so
     * it administers the scope; rank over the subject before and after the
     * operation, or the subject is the actor and was allowed
     * `authorization:administration.self`; and every action gained, held by the
     * actor or covered by a grantable right it holds.
     *
     * @param  list<string>  $actor
     * @param  string  $subject
     * @param  list<string>  $gained
     * @param  array{string, bool, list<string>, string}  $operation
     * @return void
     */
    private static function assertJustified(array $actor, string $subject, array $gained, array $operation): void
    {
        [$action, $isSenior, $grantable, $where] = $operation;

        if ($gained === []) {
            return;
        }

        $where    = "{$subject} gained " . \implode(', ', $gained) . " {$where}";
        $unbacked = \array_filter($gained, static fn (string $gain): bool => !\in_array($gain, $actor, true) && !self::isCovered($grantable, $gain));

        self::assertContains($action, $actor, "The actor does not administer the scope: {$where}");
        self::assertTrue($subject === 'actor' || $isSenior, "The actor does not outrank the subject before and after: {$where}");
        self::assertTrue($subject !== 'actor' || \in_array(Actions::ADMINISTRATION_SELF, $actor, true), "The actor benefited itself unallowed: {$where}");
        self::assertSame([], \array_values($unbacked), "The actor handed out what it could not take: {$where}");
    }

    /**
     * Assert that every subject but the actor the actor outranked in a scope
     * before an operation that changed someone else, it still outranks there
     * after it: no operation leaves a subject as senior as the actor, whether
     * or not it gained an action.
     *
     * @param  array<string, array<string, bool>>  $before
     * @param  array<string, array<string, bool>>  $after
     * @param  string  $replay
     * @return void
     */
    private static function assertNoneRanked(array $before, array $after, string $replay): void
    {
        foreach ($before as $scope => $subjects) {
            foreach ($subjects as $subject => $isOutranked) {
                self::assertTrue($subject === 'actor' || !$isOutranked || $after[$scope][$subject], "The operation left {$subject} as senior as the actor in {$scope}.\n{$replay}");
            }
        }
    }

    /**
     * Determine whether a grantable right covers the action: one of the
     * patterns matches it.
     *
     * @param  list<string>  $grantable
     * @param  string  $action
     * @return bool
     */
    private static function isCovered(array $grantable, string $action): bool
    {
        foreach ($grantable as $pattern) {
            if (\fnmatch($pattern, $action, \FNM_NOESCAPE)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return, by scope, the platform and every tenant, and by subject, whether
     * the actor outranks it there, ranked as `canActOn()` ranks them in that
     * tenant's scope, so the actor's roles held in the tenant and above it
     * count, as the rank rule counts them in the tenant a change holds in.
     *
     * @param  \Tests\Integration\Administration\EscalationScenario  $scenario
     * @return array<string, array<string, bool>>
     */
    private function outranked(EscalationScenario $scenario): array
    {
        $ranked = [];

        foreach ([null, ...$scenario->tenants] as $tenant) {
            foreach ($scenario->subjects as $subject) {
                $this->forgetState();

                $actor = StubGrantee::query()->whereKey($scenario->actorModel->getKey())->firstOrFail();

                $scope = EscalationScenario::key($tenant, 'platform');

                $ranked[$scope][EscalationScenario::key($subject)] = TenantScope::within($tenant, null, static fn (): bool => $actor->canActOn($subject));
            }
        }

        return $ranked;
    }

    /**
     * Determine whether the actor may take the action in any scope.
     *
     * @param  array<string, list<string>>  $actor
     * @param  string  $action
     * @return bool
     */
    private static function isAllowedAnywhere(array $actor, string $action): bool
    {
        foreach ($actor as $listed) {
            if (\in_array($action, $listed, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Record the package's change events from now on, forgetting those recorded
     * before.
     *
     * @return \ArrayObject<int, string>
     */
    private static function recording(): \ArrayObject
    {
        /** @var \ArrayObject<int, string> $changes */
        $changes = new \ArrayObject;

        Event::forget('*');
        Event::listen('*', static function (string $name, array $payload) use ($changes): void {
            $event = $payload[0] ?? null;

            if (!$event instanceof AuthorizationEvent || $event instanceof DecisionEvaluated || $event instanceof AuthorizationFailed) {
                return;
            }

            $changes->append($event::class);
        });

        return $changes;
    }
}
