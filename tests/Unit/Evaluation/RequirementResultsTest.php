<?php

declare(strict_types = 1);

namespace Tests\Unit\Evaluation;

use Carbon\CarbonImmutable;
use Illuminate\Support\Carbon;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement;
use SineMacula\Laravel\Authorization\Evaluation\DecisionMemory;
use SineMacula\Laravel\Authorization\Evaluation\LastDecisionStore;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResult;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResults;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\CredentialScopes;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Fixtures\BenchmarkGrantee;
use Tests\TestCase;

/**
 * Unit tests for what the requirement checker found in a request or job.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RequirementResults::class)]
final class RequirementResultsTest extends TestCase
{
    /** @var int How many times the checker was asked. */
    private int $asked = 0;

    /**
     * Fix the clock.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow('2026-12-21 12:00:00');
    }

    /**
     * Release the clock.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * Provide the results kept for the request, whatever their kind.
     *
     * @return iterable<string, array{\SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null}>
     */
    public static function keptProvider(): iterable
    {
        yield 'unmet' => [RequirementResult::unmet(['multifactor'])];
        yield 'undecidable' => [null];
        yield 'met with an instant' => [RequirementResult::met(CarbonImmutable::parse('2026-12-21 12:10:00'))];
    }

    /**
     * A result is asked for once per requirement and subject, then reused.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null  $result
     * @return void
     */
    #[DataProvider('keptProvider')]
    public function testAResultIsAskedForOnceAndReused(?RequirementResult $result): void
    {
        $results     = new RequirementResults;
        $subject     = self::subject();
        $requirement = self::requirement(['multifactor' => 900]);

        self::assertSame($result, $results->remember($requirement, $subject, $this->answering($result)));
        self::assertSame($result, $results->remember($requirement, $subject, $this->answering(RequirementResult::met())));
        self::assertSame(1, $this->asked);
    }

    /**
     * A met result without an instant is kept only for a requirement with no
     * maximum age.
     *
     * @return void
     */
    public function testAMetResultWithoutAnInstantIsKeptOnlyWithoutAMaximumAge(): void
    {
        $results = new RequirementResults;
        $subject = self::subject();
        $aged    = self::requirement(['multifactor' => 900]);
        $ageless = self::requirement(['multifactor' => null]);

        $results->remember($aged, $subject, $this->answering(RequirementResult::met()));
        $results->remember($aged, $subject, $this->answering(RequirementResult::met()));

        self::assertSame(2, $this->asked);

        $results->remember($ageless, $subject, $this->answering(RequirementResult::met()));
        $results->remember($ageless, $subject, $this->answering(RequirementResult::met()));

        self::assertSame(3, $this->asked);
    }

    /**
     * A met result is reused only until the instant it stays met until.
     *
     * @return void
     */
    public function testAMetResultLapsesAtItsInstant(): void
    {
        $results     = new RequirementResults;
        $subject     = self::subject();
        $requirement = self::requirement(['multifactor' => 60]);
        $met         = RequirementResult::met(CarbonImmutable::parse('2026-12-21 12:01:00'));

        $results->remember($requirement, $subject, $this->answering($met));
        $results->remember($requirement, $subject, $this->answering($met));

        Carbon::setTestNow('2026-12-21 12:01:00');

        $results->remember($requirement, $subject, $this->answering($met));

        self::assertSame(2, $this->asked);
    }

    /**
     * Another requirement, maximum age, minimum level, session, subject or
     * application is asked for afresh.
     *
     * @return void
     */
    public function testAnyDifferenceInTheRequirementOrSubjectIsAskedForAfresh(): void
    {
        $results = new RequirementResults;
        $user    = new \stdClass;
        $other   = new \stdClass;
        $unmet   = RequirementResult::unmet(['multifactor']);

        $cases = [
            [self::requirement(['multifactor' => 60]), new Subject($user, $user, session: 's1')],
            [self::requirement(['multifactor' => 61]), new Subject($user, $user, session: 's1')],
            [new AuthenticationRequirement(['assurance_level' => null], 'aal2'), new Subject($user, $user, session: 's1')],
            [new AuthenticationRequirement(['assurance_level' => null], 'aal3'), new Subject($user, $user, session: 's1')],
            [self::requirement(['multifactor' => 60]), new Subject($user, $user, session: 's2')],
            [self::requirement(['multifactor' => 60]), new Subject($other, $other, session: 's1')],
            [self::requirement(['multifactor' => 60]), new Subject($user, $user, application: 'console', session: 's1')],
            [self::requirement(['multifactor' => 60]), new Subject($user, $user, session: 's1', scopes: CredentialScopes::of(['posts:read']))],
        ];

        foreach ($cases as [$requirement, $subject]) {
            $results->remember($requirement, $subject, $this->answering($unmet));
            $results->remember($requirement, $subject, $this->answering($unmet));
        }

        self::assertSame(8, $this->asked);
    }

    /**
     * A check made in another tenant's scope, or just below it, is asked for
     * afresh.
     *
     * @return void
     */
    public function testAnotherScopeIsAskedForAfresh(): void
    {
        $results     = new RequirementResults;
        $subject     = self::subject();
        $requirement = self::requirement(['multifactor' => null]);
        $tenant      = new Reference('tenant', 'a');

        $results->remember($requirement, $subject, $this->answering(null));
        TenantScope::within($tenant, null, fn (): ?RequirementResult => $results->remember($requirement, $subject, $this->answering(null)));
        TenantScope::within($tenant, null, fn (): ?RequirementResult => $results->remember($requirement, $subject, $this->answering(null)), true);
        $results->remember($requirement, $subject, $this->answering(null));

        self::assertSame(3, $this->asked);
    }

    /**
     * Two instances of the same model are one subject.
     *
     * @return void
     */
    public function testTwoInstancesOfOneModelAreOneSubject(): void
    {
        $results     = new RequirementResults;
        $requirement = self::requirement(['multifactor' => null]);
        $first       = new BenchmarkGrantee(['id' => 'user-1']);
        $second      = new BenchmarkGrantee(['id' => 'user-1']);

        $results->remember($requirement, new Subject($first, $first, session: 's1'), $this->answering(null));
        $results->remember($requirement, new Subject($second, $second, session: 's1'), $this->answering(null));

        self::assertSame(1, $this->asked);
    }

    /**
     * Instances of one model on different connections, or models of different
     * classes with one key, are different subjects; one model on one connection
     * is one subject.
     *
     * @return void
     */
    public function testOneModelOnTwoConnectionsIsTwoSubjects(): void
    {
        $results     = new RequirementResults;
        $requirement = self::requirement(['multifactor' => null]);
        $first       = (new BenchmarkGrantee(['id' => 'user-1']))->setConnection('a');
        $second      = (new BenchmarkGrantee(['id' => 'user-1']))->setConnection('b');
        $other       = new StubGrantee(['id' => 'user-1']);
        $same        = new BenchmarkGrantee(['id' => 'user-1']);

        foreach ([$first, $second, $other, $same, (new BenchmarkGrantee(['id' => 'user-1']))->setConnection('a')] as $model) {
            $results->remember($requirement, new Subject($model, $model, session: 's1'), $this->answering(null));
        }

        self::assertSame(4, $this->asked);
    }

    /**
     * Every result is forgotten when the decisions are.
     *
     * @return void
     */
    public function testForgettingTheDecisionsForgetsEveryResult(): void
    {
        $results     = new RequirementResults;
        $subject     = self::subject();
        $requirement = self::requirement(['multifactor' => null]);

        $results->remember($requirement, $subject, $this->answering(RequirementResult::unmet(['multifactor'])));

        DecisionMemory::current()->forget(new LastDecisionStore);

        self::assertTrue($results->remember($requirement, $subject, $this->answering(RequirementResult::met()))?->isMet);
        self::assertSame(2, $this->asked);
    }

    /**
     * Return a callback answering the result, counting each call.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null  $result
     * @return \Closure(): ?\SineMacula\Laravel\Authorization\Evaluation\RequirementResult
     */
    private function answering(?RequirementResult $result): \Closure
    {
        return function () use ($result): ?RequirementResult {
            $this->asked++;

            return $result;
        };
    }

    /**
     * Return a subject in a session.
     *
     * @return \SineMacula\Laravel\Authorization\Subject
     */
    private static function subject(): Subject
    {
        $user = new \stdClass;

        return new Subject($user, $user, session: 'session-1');
    }

    /**
     * Return a requirement of the parts, each with its maximum age.
     *
     * @param  array<string, int|null>  $parts
     * @return \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement
     */
    private static function requirement(array $parts): AuthenticationRequirement
    {
        return new AuthenticationRequirement($parts);
    }
}
