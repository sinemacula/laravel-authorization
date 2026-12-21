<?php

declare(strict_types = 1);

namespace Tests\Unit\Evaluation;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Evaluation\CheckContext;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage;
use SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome;
use SineMacula\Laravel\Authorization\Evaluation\Explanation;
use SineMacula\Laravel\Authorization\Evaluation\ExplanationText;
use SineMacula\Laravel\Authorization\Evaluation\MandatoryRequirements;
use SineMacula\Laravel\Authorization\Evaluation\Policy;
use SineMacula\Laravel\Authorization\Evaluation\PolicyEvaluator;
use SineMacula\Laravel\Authorization\Evaluation\RequirementCheck;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResult;
use SineMacula\Laravel\Authorization\Evaluation\SessionCaps;
use SineMacula\Laravel\Authorization\Evaluation\TraceEntry;
use SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement;
use SineMacula\Laravel\Authorization\Subject;
use Tests\Feature\Stubs\StubRequirementChecker;

/**
 * Unit tests for the authentication stage of the policy evaluator: the
 * mandatory requirement every allow of an action must meet.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PolicyEvaluator::class)]
#[CoversClass(UnmetRequirement::class)]
#[CoversClass(Explanation::class)]
#[CoversClass(ExplanationText::class)]
#[CoversClass(TraceEntry::class)]
final class MandatoryAuthenticationTest extends TestCase
{
    /** @var string The action checked. */
    private const string ACTION = 'authorization:role.grant';

    /**
     * A permission held allows only once the session meets the action's
     * mandatory requirement; unmet, the check is denied as insufficient
     * authentication, naming the action and the parts unmet.
     *
     * @return void
     */
    public function testAPermissionHeldIsDeniedWhenTheRequirementIsUnmet(): void
    {
        $checker  = new StubRequirementChecker(RequirementResult::unmet(['multifactor']));
        $decision = self::evaluator()->evaluate([], self::ACTION, null, self::context($checker), [], static fn (): string => 'authorization:*');
        $unmet    = $decision->requirements[0] ?? null;

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $decision->reason);
        self::assertSame(DecisionStage::AUTHENTICATION, $decision->stage);
        self::assertSame(['multifactor'], $unmet?->unmet);
        self::assertSame(self::ACTION, $unmet->action);
        self::assertSame(['multifactor' => ['max_age' => 900]], $unmet->requirement->toArray());
        self::assertSame(['requirement' => ['multifactor' => ['max_age' => 900]], 'unmet' => ['multifactor'], 'action' => self::ACTION], $unmet->toArray());
        self::assertSame([DecisionStage::AUTHENTICATION, TraceOutcome::REFUSED], self::lastStep($decision));
        self::assertSame(['multifactor'], $decision->requirementsRead);
    }

    /**
     * A statement's allow stands once the session meets the requirement, with a
     * satisfied step, reused no longer than the requirement stays met.
     *
     * @return void
     */
    public function testAStatementsAllowStandsWhenTheRequirementIsMet(): void
    {
        $until    = CarbonImmutable::now()->addMinutes(10);
        $checker  = new StubRequirementChecker(RequirementResult::met($until));
        $policy   = Policy::fromArray(['name' => 'p', 'statements' => [['effect' => 'allow', 'actions' => [self::ACTION]]]]);
        $decision = self::evaluator()->evaluate([$policy], self::ACTION, null, self::context($checker));

        self::assertTrue($decision->isAllowed());
        self::assertSame(DecisionStage::ALLOW, $decision->stage);
        self::assertCount(1, $decision->statements);
        self::assertSame([DecisionStage::AUTHENTICATION, TraceOutcome::SATISFIED], self::lastStep($decision));
        self::assertEquals($until, $decision->freshness?->metUntil);
    }

    /**
     * A checker that throws leaves the requirement undecidable: every part is
     * unmet.
     *
     * @return void
     */
    public function testAnUndecidableRequirementLeavesEveryPartUnmet(): void
    {
        $checker   = new StubRequirementChecker(new \RuntimeException('down'));
        $evaluator = self::evaluator(['multifactor' => [], 'phishing_resistant' => []]);
        $decision  = $evaluator->evaluate([], self::ACTION, null, self::context($checker), [], static fn (): string => self::ACTION);

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $decision->reason);
        self::assertSame(['multifactor', 'phishing_resistant'], ($decision->requirements[0] ?? null)?->unmet);
        self::assertSame([DecisionStage::AUTHENTICATION, TraceOutcome::UNDECIDABLE], self::lastStep($decision));
    }

    /**
     * A denial, explicit or implicit, never reaches the stage, so the checker
     * is not asked.
     *
     * @return void
     */
    public function testADenialNeverAsksTheChecker(): void
    {
        $checker = new StubRequirementChecker(RequirementResult::met());
        $deny    = Policy::fromArray(['name' => 'p', 'statements' => [['effect' => 'deny', 'actions' => [self::ACTION]]]]);

        $denied  = self::evaluator()->evaluate([$deny], self::ACTION, null, self::context($checker), [], static fn (): string => self::ACTION);
        $unmatch = self::evaluator()->evaluate([], self::ACTION, null, self::context($checker), [], static fn (): ?string => null);

        self::assertSame(DecisionReason::EXPLICIT_DENY, $denied->reason);
        self::assertSame(DecisionReason::NO_MATCH, $unmatch->reason);
        self::assertSame([], $checker->calls);
    }

    /**
     * An action exempted by null, or with no entry, is allowed without asking
     * the checker, as it is by an evaluator given no requirements.
     *
     * @return void
     */
    public function testAnActionWithNoRequirementIsNotChecked(): void
    {
        $checker   = new StubRequirementChecker(RequirementResult::unmet(['multifactor']));
        $evaluator = new PolicyEvaluator(MandatoryRequirements::fromConfig(['authorization:role.read' => null, 'authorization:*' => ['multifactor' => []]]));
        $held      = static fn (): string => 'authorization:*';

        self::assertTrue($evaluator->evaluate([], 'authorization:role.read', null, self::context($checker), [], $held)->isAllowed());
        self::assertTrue($evaluator->evaluate([], 'posts:read', null, self::context($checker), [], $held)->isAllowed());
        self::assertTrue((new PolicyEvaluator)->evaluate([], self::ACTION, null, self::context($checker), [], $held)->isAllowed());
        self::assertSame([], $checker->calls);
    }

    /**
     * An evaluator capped to a session keeps the requirements.
     *
     * @return void
     */
    public function testACappedEvaluatorKeepsTheRequirements(): void
    {
        $checker  = new StubRequirementChecker(RequirementResult::unmet(['multifactor']));
        $capped   = self::evaluator()->capped(new SessionCaps([]));
        $decision = $capped->evaluate([], self::ACTION, null, self::context($checker), [], static fn (): string => self::ACTION);

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $decision->reason);
    }

    /**
     * The explanation of a denial at the stage names its reason, not the
     * permission that allowed, and the step as the mandatory requirement.
     *
     * @return void
     */
    public function testTheExplanationNamesTheStage(): void
    {
        $checker     = new StubRequirementChecker(RequirementResult::unmet(['multifactor']));
        $decision    = self::evaluator()->evaluate([], self::ACTION, null, self::context($checker), [], static fn (): string => 'authorization:*');
        $explanation = Explanation::of($decision);

        self::assertSame(['kind' => 'reason', 'names' => []], $explanation->cause);
        self::assertSame([DecisionStage::ADMINISTRATION, DecisionStage::IMPLICIT], $explanation->notEvaluated);
        self::assertStringContainsString('mandatory authentication requirement', $explanation->toText());
        self::assertStringContainsString('mandatory authentication requirement', $decision->trace[\count($decision->trace) - 1]->toString());
    }

    /**
     * An unmet requirement already naming an action keeps it.
     *
     * @return void
     */
    public function testAnUnmetRequirementKeepsTheActionItNames(): void
    {
        $requirement = MandatoryRequirements::fromConfig(['posts:read' => ['multifactor' => []]])->for('posts:read');

        self::assertNotNull($requirement);

        $named = new UnmetRequirement($requirement, ['multifactor'], 'posts:read');

        self::assertSame('posts:read', $named->neededBy('posts:edit')->action);
        self::assertSame('posts:edit', (new UnmetRequirement($requirement, ['multifactor']))->neededBy('posts:edit')->action);
        self::assertSame(['requirement' => ['multifactor' => ['max_age' => null]], 'unmet' => ['multifactor']], (new UnmetRequirement($requirement, ['multifactor']))->toArray());
    }

    /**
     * Return an evaluator requiring the parts for every authorization action.
     *
     * @param  array<string, array<string, mixed>>  $parts
     * @return \SineMacula\Laravel\Authorization\Evaluation\PolicyEvaluator
     */
    private static function evaluator(array $parts = ['multifactor' => ['max_age' => 900]]): PolicyEvaluator
    {
        return new PolicyEvaluator(MandatoryRequirements::fromConfig(['authorization:*' => $parts]));
    }

    /**
     * Return a context whose requirements the checker judges for a subject in a
     * session.
     *
     * @param  \Tests\Feature\Stubs\StubRequirementChecker  $checker
     * @return \SineMacula\Laravel\Authorization\Evaluation\CheckContext
     */
    private static function context(StubRequirementChecker $checker): CheckContext
    {
        $user = new \stdClass;

        return new CheckContext([], [], new RequirementCheck($checker, new Subject($user, $user, session: 'session-1')));
    }

    /**
     * Return the stage and outcome of the decision's last step.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Decision  $decision
     * @return array{\SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage, \SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome}|null
     */
    private static function lastStep(Decision $decision): ?array
    {
        $step = $decision->trace[\array_key_last($decision->trace) ?? 0] ?? null;

        return $step === null ? null : [$step->stage, $step->outcome];
    }
}
