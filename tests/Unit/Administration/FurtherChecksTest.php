<?php

declare(strict_types = 1);

namespace Tests\Unit\Administration;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Administration\FurtherChecks;
use SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement;
use SineMacula\Laravel\Authorization\Evaluation\CheckContext;
use SineMacula\Laravel\Authorization\Evaluation\CheckSources;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage;
use SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome;
use SineMacula\Laravel\Authorization\Evaluation\RequirementFreshness;
use SineMacula\Laravel\Authorization\Evaluation\SessionCaps;
use SineMacula\Laravel\Authorization\Evaluation\TraceEntry;
use SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResourceReference;

/**
 * Unit tests for `FurtherChecks`, what the administration stage may ask of the
 * decision pipeline.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(FurtherChecks::class)]
final class FurtherChecksTest extends TestCase
{
    /**
     * The checks carry the subject, decide each further check through the
     * pipeline's callback, on the resource given or none, and gather each
     * check's sources through the other; with no tenant given, the check is
     * made from the platform.
     *
     * @return void
     */
    public function testItAsksThePipeline(): void
    {
        $subject  = new Subject(new \stdClass);
        $decision = Decision::allow(DecisionStage::ALLOW);
        $resource = ResourceReference::record('post', '1');
        $asked    = [];
        $checks   = new FurtherChecks(
            $subject,
            static function (string $action, ?ResourceReference $on) use (&$asked, $decision): Decision {
                $asked[] = [$action, $on];

                return $decision;
            },
            static function (string $action) use (&$asked): null {
                $asked[] = [$action];

                return null;
            },
        );

        self::assertSame($subject, $checks->subject);
        self::assertSame($decision, $checks->decide('posts:edit', $resource));
        self::assertSame($decision, $checks->decide('posts:read'));
        self::assertNull($checks->sources('posts:edit'));
        self::assertSame([['posts:edit', $resource], ['posts:read', null], ['posts:edit']], $asked);
        self::assertNull($checks->from);
    }

    /**
     * The checks carry the tenant the check is made from, for the owner rule.
     *
     * @return void
     */
    public function testItCarriesTheTenantTheCheckIsMadeFrom(): void
    {
        $tenant = new Reference('tenant', 'a');
        $checks = new FurtherChecks(new Subject(new \stdClass), static fn (): Decision => Decision::allow(DecisionStage::ALLOW), static fn (): null => null, $tenant);

        self::assertSame($tenant, $checks->from);
    }

    /**
     * The sources the pipeline gathers for a further check are handed back as
     * they are.
     *
     * @return void
     */
    public function testItHandsBackTheSourcesThePipelineGathers(): void
    {
        $sources = new CheckSources([], null, [], new CheckContext, static fn (): ?string => null, new SessionCaps);
        $checks  = new FurtherChecks(new Subject(new \stdClass), static fn (): Decision => Decision::allow(DecisionStage::ALLOW), static fn (): CheckSources => $sources);

        self::assertSame($sources, $checks->sources('posts:edit'));
    }

    /**
     * Every authentication requirement a further check read is kept, and
     * carried into the decision the stage returns, which then names its own and
     * theirs, once each, sorted, and may be reused no longer than the earliest
     * of them stays met; before any further check read one, the decision is
     * carried as it is.
     *
     * @return void
     */
    public function testItCarriesTheRequirementsItsChecksRead(): void
    {
        $one     = new RequirementFreshness('session-1', new \DateTimeImmutable('2026-11-06 13:00:00'));
        $noon    = new RequirementFreshness('session-1', new \DateTimeImmutable('2026-11-06 12:00:00'));
        $early   = new RequirementFreshness('session-1', new \DateTimeImmutable('2026-11-06 11:00:00'));
        $further = [
            'posts:edit'   => Decision::allow(DecisionStage::ALLOW)->withFreshness($one, ['multifactor']),
            'posts:delete' => Decision::deny(DecisionReason::NO_MATCH, DecisionStage::IMPLICIT)->withFreshness($noon, ['phishing_resistant']),
            'posts:read'   => Decision::allow(DecisionStage::ALLOW),
        ];
        $checks = new FurtherChecks(new Subject(new \stdClass), static fn (string $action): Decision => $further[$action], static fn (): null => null);
        $plain  = Decision::allow(DecisionStage::ALLOW);

        self::assertSame($plain, $checks->carriedInto($plain));

        foreach (\array_keys($further) as $action) {
            $checks->decide($action);
        }

        $carried = $checks->carriedInto($plain);
        $own     = $checks->carriedInto(Decision::deny(DecisionReason::NO_MATCH, DecisionStage::IMPLICIT)->withFreshness($early, ['multifactor', 'biometric']));

        self::assertTrue($carried->isAllowed());
        self::assertSame(['multifactor', 'phishing_resistant'], $carried->requirementsRead);
        self::assertSame($noon, $carried->freshness);
        self::assertFalse($own->isAllowed());
        self::assertSame(['biometric', 'multifactor', 'phishing_resistant'], $own->requirementsRead);
        self::assertSame($early, $own->freshness);
    }

    /**
     * A decision every constraint lets through stands, an allow with a
     * satisfied step and one that needs a step-up as it is.
     *
     * @return void
     */
    public function testADecisionTheConstraintsLetThroughStands(): void
    {
        $allowed = Decision::allow(DecisionStage::ALLOW);
        $stepUp  = self::insufficient('posts:own');
        $checks  = self::checks([]);
        $none    = static fn (): null => null;

        self::assertSame([TraceOutcome::SATISFIED], \array_map(static fn (TraceEntry $step): TraceOutcome => $step->outcome, $checks->concluded($allowed, $none)->trace));
        self::assertSame($stepUp, $checks->concluded($stepUp, $none));
    }

    /**
     * A refusal only further checks denied for an unmet requirement make, and
     * that holds no longer once they are met, asks for a step-up naming every
     * requirement, the decision's own included.
     *
     * @return void
     */
    public function testARefusalAStepUpAnswersAsksForOne(): void
    {
        $checks  = self::checks(['posts:edit' => self::insufficient(), 'posts:own' => self::insufficient('posts:own')]);
        $refused = $checks->concluded(self::insufficient('posts:mine'), self::needing(['posts:edit', 'posts:own']));
        $actions = \array_map(static fn (UnmetRequirement $requirement): ?string => $requirement->action, $refused->requirements);

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $refused->reason);
        self::assertSame(DecisionStage::ADMINISTRATION, $refused->stage);
        self::assertSame(['posts:mine', 'posts:edit', 'posts:own'], $actions);
        self::assertSame(DecisionReason::ADMINISTRATION_UNPROVABLE->value, $refused->trace[\count($refused->trace) - 1]->cap);
    }

    /**
     * A refusal a further check denied for another reason takes part in is a
     * denial for its reason, after the decision's trace, whatever other checks
     * needed a step-up.
     *
     * @return void
     */
    public function testARefusalAnotherDenialTakesPartInIsReported(): void
    {
        $trace   = [new TraceEntry(DecisionStage::DENY, TraceOutcome::UNCAPPED), new TraceEntry(DecisionStage::ALLOW, TraceOutcome::HELD)];
        $checks  = self::checks(['posts:edit' => self::insufficient(), 'posts:read' => Decision::deny(DecisionReason::NO_MATCH, DecisionStage::IMPLICIT)]);
        $refused = $checks->concluded(Decision::allow(DecisionStage::ALLOW, [], $trace), self::needing(['posts:edit', 'posts:read']));

        self::assertSame(DecisionReason::ADMINISTRATION_UNPROVABLE, $refused->reason);
        $outcomes = \array_map(static fn (TraceEntry $step): TraceOutcome => $step->outcome, $refused->trace);

        self::assertSame([TraceOutcome::UNCAPPED, TraceOutcome::HELD, TraceOutcome::REFUSED], $outcomes);
    }

    /**
     * A refusal that still holds once every unmet requirement is met is a
     * denial for the reason that still refuses.
     *
     * @return void
     */
    public function testARefusalAStepUpCannotAnswerIsReportedForWhatStillRefuses(): void
    {
        $checks = self::checks(['posts:edit' => self::insufficient()]);
        $rank   = static fn (FurtherChecks $checks): DecisionReason => $checks->decide('posts:edit')->isAllowed()
            ? DecisionReason::ADMINISTRATION_RANK
            : DecisionReason::ADMINISTRATION_SCOPE;

        self::assertSame(DecisionReason::ADMINISTRATION_RANK, $checks->concluded(Decision::allow(DecisionStage::ALLOW), $rank)->reason);
        $always = static fn (): DecisionReason => DecisionReason::ADMINISTRATION_RANK;

        self::assertSame(DecisionReason::ADMINISTRATION_RANK, self::checks([])->concluded(Decision::allow(DecisionStage::ALLOW), $always)->reason);
    }

    /**
     * The rerun counts too: a check it reaches refused for another reason is
     * reported rather than a step-up, and a requirement only it uncovers is
     * named with the rest.
     *
     * @return void
     */
    public function testWhatTheRerunReachesCounts(): void
    {
        // One route needs both checks, the other its own alone.
        $inTurn = static function (FurtherChecks $checks): ?DecisionReason {
            $first = $checks->decide('posts:edit')->isAllowed() && $checks->decide('posts:own')->isAllowed();

            return $first || $checks->decide('posts:alt')->isAllowed() ? null : DecisionReason::ADMINISTRATION_UNPROVABLE;
        };

        $other   = Decision::deny(DecisionReason::NO_MATCH, DecisionStage::IMPLICIT);
        $denied  = self::checks(['posts:edit' => self::insufficient(), 'posts:own' => $other, 'posts:alt' => self::insufficient()]);
        $own     = self::insufficient('posts:own')->withFreshness(new RequirementFreshness('session-1'), ['phishing_resistant']);
        $stepUp  = self::checks(['posts:edit' => self::insufficient(), 'posts:own' => $own, 'posts:alt' => self::insufficient()]);
        $refused = $stepUp->concluded(Decision::allow(DecisionStage::ALLOW), $inTurn);
        $actions = \array_map(static fn (UnmetRequirement $requirement): ?string => $requirement->action, $refused->requirements);

        self::assertSame(DecisionReason::ADMINISTRATION_UNPROVABLE, $denied->concluded(Decision::allow(DecisionStage::ALLOW), $inTurn)->reason);
        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $refused->reason);
        self::assertSame(['posts:edit', 'posts:alt', 'posts:own'], $actions);
        self::assertSame(['phishing_resistant'], $refused->requirementsRead);
    }

    /**
     * Return further checks answering each action with its decision.
     *
     * @param  array<string, \SineMacula\Laravel\Authorization\Evaluation\Decision>  $answers
     * @return \SineMacula\Laravel\Authorization\Administration\FurtherChecks
     */
    private static function checks(array $answers): FurtherChecks
    {
        return new FurtherChecks(new Subject(new \stdClass), static fn (string $action): Decision => $answers[$action], static fn (): null => null);
    }

    /**
     * Return a refusal that refuses as unprovable unless every action is
     * allowed.
     *
     * @param  list<string>  $actions
     * @return \Closure(\SineMacula\Laravel\Authorization\Administration\FurtherChecks): (\SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null)
     */
    private static function needing(array $actions): \Closure
    {
        return static function (FurtherChecks $checks) use ($actions): ?DecisionReason {
            $allowed = \array_map(static fn (string $action): bool => $checks->decide($action)->isAllowed(), $actions);

            return \in_array(false, $allowed, true) ? DecisionReason::ADMINISTRATION_UNPROVABLE : null;
        };
    }

    /**
     * Return a denial for an unmet multifactor requirement, naming the action
     * when one is given.
     *
     * @param  string|null  $action
     * @return \SineMacula\Laravel\Authorization\Evaluation\Decision
     */
    private static function insufficient(?string $action = null): Decision
    {
        $unmet = new UnmetRequirement(new AuthenticationRequirement(['multifactor' => null]), ['multifactor'], $action);

        return Decision::insufficientAuthentication(DecisionStage::AUTHENTICATION, [], [$unmet]);
    }
}
