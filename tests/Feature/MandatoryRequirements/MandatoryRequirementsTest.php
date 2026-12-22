<?php

declare(strict_types = 1);

namespace Tests\Feature\MandatoryRequirements;

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\FurtherChecks;
use SineMacula\Laravel\Authorization\AuthorizationManager;
use SineMacula\Laravel\Authorization\Context\CheckContextFactory;
use SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Evaluation\CheckInput;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\MandatoryRequirements;
use SineMacula\Laravel\Authorization\Evaluation\PolicyEvaluator;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResult;
use SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement;
use SineMacula\Laravel\Authorization\Exceptions\AuthorizationException;
use SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException;
use SineMacula\Laravel\Authorization\Exceptions\QueryScopeRefusedException;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Query\QueryAuthorizer;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\GuardrailService;
use SineMacula\Laravel\Authorization\Services\Support\GuardrailAuthority;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use Tests\Feature\Stubs\Enums\PermissionEnum;
use Tests\Feature\Stubs\FixedSubjectResolver;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubRequirementChecker;
use Tests\Fixtures\QueryScoping\InvariantRequirementChecker;
use Tests\Fixtures\QueryScoping\ScopedPost;
use Tests\TestCase;

/**
 * Feature tests for the mandatory authentication requirements of actions:
 * checks, bulk checks and listings ask the checker once per requirement, a
 * delegated administration call is refused with the requirement unmet and the
 * action that needed it, and a scoped query keeps no row while it is unmet.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(AuthorizationManager::class)]
#[CoversClass(FurtherChecks::class)]
#[CoversClass(GuardrailAuthority::class)]
#[CoversClass(QueryAuthorizer::class)]
final class MandatoryRequirementsTest extends TestCase
{
    /** @var array<string, array<string, array<string, int>>|null> The requirements the tests configure. */
    private const array REQUIREMENTS = [
        'posts:read'      => null,
        'posts:*'         => ['multifactor' => ['max_age' => 900]],
        'authorization:*' => ['multifactor' => ['max_age' => 900]],
    ];

    /**
     * A batch of checks asks the checker once, and every check of it is allowed
     * once the requirement is met, reused no longer than it stays met.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testABatchAsksTheCheckerOnce(): void
    {
        $until   = CarbonImmutable::now()->addMinutes(5);
        $checker = $this->signIn(RequirementResult::met($until));

        $decisions = Authorization::checkMany(\array_fill(0, 20, new CheckInput('posts:edit')));

        self::assertSame(\array_fill(0, 20, true), \array_map(static fn (Decision $decision): bool => $decision->isAllowed(), $decisions));
        self::assertEquals($until, $decisions[19]->freshness?->metUntil);
        self::assertCount(1, $checker->calls);
    }

    /**
     * With the requirement unmet, every check is denied as insufficient
     * authentication naming the action, and the checker is asked once until the
     * decisions are forgotten.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnmetRequirementDeniesEveryCheckUntilForgotten(): void
    {
        $checker = $this->signIn(RequirementResult::unmet(['multifactor']));

        $first  = Authorization::check('posts:edit');
        $second = Authorization::check('posts:publish');

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $first->reason);
        self::assertSame('posts:edit', ($first->requirements[0] ?? null)?->action);
        self::assertSame('posts:publish', ($second->requirements[0] ?? null)?->action);
        self::assertTrue(Authorization::check('posts:read')->isAllowed());

        $asked = static fn (): int => \count($checker->calls);

        self::assertSame(1, $asked());

        Authorization::forgetDecisionsFor('session-1');
        Authorization::check('posts:edit');

        self::assertSame(2, $asked());
    }

    /**
     * A listing leaves out the actions whose requirement is unmet, and asks the
     * checker once for all of them.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAListingAsksTheCheckerOnce(): void
    {
        $this->container()->make('config')->set('authorization.permission_enums', [PermissionEnum::class]);

        $checker = $this->signIn(RequirementResult::unmet(['multifactor']), ['posts:create' => null, 'posts:*' => ['multifactor' => []]]);

        StubGrantee::query()->findOrFail('user-1')->givePermission(self::permission('posts:*'));

        self::assertSame(['posts:create'], Authorization::permissionsFor(null, AuthorizationScope::current()));
        self::assertCount(1, $checker->calls);
    }

    /**
     * A batch makes as many queries with a requirement as without one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testABatchMakesNoMoreQueriesForARequirement(): void
    {
        $checks = \array_fill(0, 20, new CheckInput('posts:edit'));

        $this->signIn(RequirementResult::met(), []);
        $without = self::queriesOf(static fn (): array => Authorization::checkMany($checks));

        $this->signIn(RequirementResult::met());
        $with = self::queriesOf(static fn (): array => Authorization::checkMany($checks));

        self::assertSame($without, $with);
    }

    /**
     * A delegated grant is refused as insufficient authentication when the
     * actor's session does not meet the administration action's requirement,
     * and a trusted one, made with no actor, is not checked.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADelegatedGrantNeedsTheRequirementAndATrustedOneDoesNot(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']));

        $actor = self::actor(['authorization:*', 'posts:edit']);
        $user  = StubGrantee::query()->create(['id' => 'user']);

        $refusal = self::refusalOf(static fn (): mixed => self::grants()->grantPermission($user, self::permission('posts:edit'), null, $actor));

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $refusal->getReason());
        self::assertSame('authorization:permission.grant', ($refusal->getDecision()?->requirements[0] ?? null)?->action);
        self::assertFalse($user->hasPermission('posts:edit'));

        self::grants()->grantPermission($user, self::permission('posts:edit'));

        self::assertTrue($user->refresh()->hasPermission('posts:edit'));
    }

    /**
     * A grant every failing further check of which failed only for an unmet
     * requirement, and that would pass with those met, is refused as
     * insufficient authentication, naming the action of each.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAStepUpIsAskedForWhenMeetingTheRequirementsLetsTheGrantThrough(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']), ['authorization:permission.grant' => null, '*' => ['multifactor' => []]]);

        $actor   = self::actor(['authorization:permission.grant', 'authorization:permission.grantable', 'posts:edit']);
        $user    = StubGrantee::query()->create(['id' => 'user']);
        $refusal = self::refusalOf(static fn (): mixed => self::grants()->grantPermission($user, self::permission('posts:edit'), null, $actor));
        $actions = \array_map(static fn (UnmetRequirement $unmet): ?string => $unmet->action, $refusal->requirements());

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $refusal->getReason());
        self::assertContains('posts:edit', $actions);
        self::assertContains('authorization:permission.grantable', $actions);
    }

    /**
     * A grant a further check of which failed for another reason is refused for
     * the constraint that failed, never as insufficient authentication, since a
     * step-up would not let it through.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherFailureIsReportedRatherThanAStepUp(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']), ['posts:*' => ['multifactor' => []]]);

        $actor = self::actor(['authorization:permission.grant', 'posts:edit']);
        $user  = StubGrantee::query()->create(['id' => 'user']);

        $grant = static fn (): mixed => self::grants()->grantPermission($user, self::permission('posts:edit'), null, $actor);

        self::assertSame(DecisionReason::ADMINISTRATION_UNPROVABLE, self::denialOf($grant));
    }

    /**
     * A grant one route of which needs a step-up while another holds is made.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnAlternativeRouteThatHoldsLetsTheGrantThrough(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']), ['posts:*' => ['multifactor' => []]]);

        $actor = self::actor(['authorization:permission.grant', 'authorization:permission.grantable', 'posts:edit']);
        $user  = StubGrantee::query()->create(['id' => 'user']);

        self::grants()->grantPermission($user, self::permission('posts:edit'), null, $actor);

        self::assertTrue($user->refresh()->hasPermission('posts:edit'));
    }

    /**
     * A change whose own action needs a step-up, but which a constraint would
     * refuse anyway, is refused for that constraint.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAConstraintThatRefusesAnywayIsReportedRatherThanAStepUp(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']), []);

        $actor = self::actor(['authorization:*', 'posts:edit'], null);
        $user  = StubGrantee::query()->create(['id' => 'user']);
        $grant = static fn (): mixed => self::grants()->grantPermission($user, self::permission('posts:edit'), null, $actor);

        self::grants()->grantRole($user, Role::query()->create(['name' => 'junior', 'rank' => 5]));

        $unrequired = self::denialOf($grant);

        $this->signIn(RequirementResult::unmet(['multifactor']));

        self::assertNotSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $unrequired);
        self::assertSame($unrequired, self::denialOf($grant));
    }

    /**
     * A guardrail change by an actor whose session does not meet the
     * requirement is refused with the decision, so the caller can step up.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGuardrailChangeCarriesTheUnmetRequirement(): void
    {
        $this->signIn(RequirementResult::unmet(['multifactor']));

        $actor   = self::actor(['authorization:*']);
        $policy  = Policy::query()->create(['name' => 'no-delete', 'document' => ['statements' => [['effect' => 'deny', 'actions' => ['posts:delete']]]]]);
        $refusal = self::refusalOf(static fn (): mixed => app(GuardrailService::class)->set($policy, null, $actor));

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $refusal->getReason());
        self::assertSame('authorization:guardrail.manage', ($refusal->getDecision()?->requirements[0] ?? null)?->action);
    }

    /**
     * A scoped query keeps no row while the requirement is unmet, every row the
     * subject may act on once it is met, and is refused for a checker that may
     * judge it differently by scope.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAScopedQueryIsGatedWhenItIsBuilt(): void
    {
        $this->signIn(RequirementResult::met());

        StubGrantee::query()->findOrFail('user-1')->givePermission(self::permission('posts:view'));
        ScopedPost::query()->create(['title' => 'first']);
        ScopedPost::query()->create(['title' => 'second']);

        $this->bindChecker(new InvariantRequirementChecker(false));
        self::assertCount(0, ScopedPost::query()->whereAuthorized('posts:view')->get()); // @phpstan-ignore method.notFound

        $this->bindChecker(new InvariantRequirementChecker(true));
        self::assertCount(2, ScopedPost::query()->whereAuthorized('posts:view')->get()); // @phpstan-ignore method.notFound

        $this->bindChecker(new StubRequirementChecker(RequirementResult::met()));
        $this->expectException(QueryScopeRefusedException::class);

        ScopedPost::query()->whereAuthorized('posts:view'); // @phpstan-ignore method.notFound
    }

    /**
     * The map is built once per request or job, from the configuration then,
     * and afresh in the next, as are the checker's answers.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheMapAndTheAnswersBelongToTheRequestOrJob(): void
    {
        $checker = $this->signIn(RequirementResult::unmet(['multifactor']));
        $app     = $this->container();
        $map     = $app->make(MandatoryRequirements::class);

        Authorization::check('posts:edit');

        self::assertSame($map, $app->make(MandatoryRequirements::class));

        $app->forgetScopedInstances();
        $app->make('config')->set('authorization.mandatory_requirements', []);
        Authorization::clearResolvedInstance('authorization');

        self::assertNotSame($map, $app->make(MandatoryRequirements::class));
        self::assertTrue(Authorization::check('posts:edit')->isAllowed());
        self::assertCount(1, $checker->calls);
    }

    /**
     * Sign in a user holding every posts action, in a session the checker
     * answers, with the requirements configured.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\RequirementResult  $answer
     * @param  array<string, mixed>  $requirements
     * @return \Tests\Feature\Stubs\StubRequirementChecker
     *
     * @throws \Throwable
     */
    private function signIn(RequirementResult $answer, array $requirements = self::REQUIREMENTS): StubRequirementChecker
    {
        $user = StubGrantee::query()->firstOrCreate(['id' => 'user-1']);

        foreach (['posts:read', 'posts:edit', 'posts:publish'] as $name) {
            $user->givePermission(self::permission($name));
        }

        $this->container()->make('config')->set('authorization.mandatory_requirements', $requirements);
        $this->container()->instance(SubjectResolver::class, new FixedSubjectResolver(new Subject($user, $user, null, null, 'web', 'session-1')));

        $checker = new StubRequirementChecker($answer);

        $this->bindChecker($checker);

        return $checker;
    }

    /**
     * Bind the checker, with everything that holds it built afresh.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker  $checker
     * @return void
     */
    private function bindChecker(AuthenticationRequirementChecker $checker): void
    {
        $app = $this->container();

        $app->instance(AuthenticationRequirementChecker::class, $checker);

        $held = ['authorization', AuthorizationManager::class, CheckContextFactory::class, MandatoryRequirements::class, PolicyEvaluator::class, ResolvedTenant::class];

        foreach ($held as $abstract) {
            $app->forgetInstance($abstract);
        }

        Authorization::clearResolvedInstance('authorization');
    }

    /**
     * Return how many queries the callback makes.
     *
     * @param  \Closure(): mixed  $callback
     * @return int
     */
    private static function queriesOf(\Closure $callback): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();

        $callback();

        $count = \count(DB::getQueryLog());

        DB::disableQueryLog();

        return $count;
    }

    /**
     * Return the refusal the call throws.
     *
     * @param  \Closure(): mixed  $call
     * @return \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException
     */
    private static function refusalOf(\Closure $call): InsufficientAuthenticationException
    {
        try {
            $call();
        } catch (InsufficientAuthenticationException $exception) {
            return $exception;
        }

        self::fail('The call was not refused.');
    }

    /**
     * Return the reason the call is refused for with the package's denial.
     *
     * @param  \Closure(): mixed  $call
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason
     */
    private static function denialOf(\Closure $call): DecisionReason
    {
        try {
            $call();
        } catch (AuthorizationException $exception) {
            return $exception->getReason();
        }

        self::fail('The call was not refused.');
    }

    /**
     * Return an acting administrator of the rank, or of none, holding the
     * permissions platform-wide.
     *
     * @param  list<string>  $permissions
     * @param  int|null  $rank
     * @return \SineMacula\Laravel\Authorization\Administration\ActingContext
     *
     * @throws \Throwable
     */
    private static function actor(array $permissions, ?int $rank = 1): ActingContext
    {
        $actor = StubGrantee::query()->create(['id' => 'admin']);

        if ($rank !== null) {
            self::grants()->grantRole($actor, Role::query()->create(['name' => 'senior', 'rank' => $rank]));
        }

        foreach ($permissions as $name) {
            self::grants()->grantPermission($actor, self::permission($name));
        }

        return ActingContext::for($actor);
    }

    /**
     * Return the permission of the name, created on first use.
     *
     * @param  string  $name
     * @return \SineMacula\Laravel\Authorization\Models\Permission
     */
    private static function permission(string $name): Permission
    {
        return Permission::query()->firstOrCreate(['name' => $name]);
    }

    /**
     * Return the grant service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\GrantService
     */
    private static function grants(): GrantService
    {
        return app(GrantService::class);
    }
}
