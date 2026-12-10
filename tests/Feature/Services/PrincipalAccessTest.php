<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\AuthorizationManager;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Events\DecisionEvaluated;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\GuardrailService;
use SineMacula\Laravel\Authorization\Services\PrincipalAccess;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\CredentialScopes;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Concerns\ActsAsTenant;
use Tests\Concerns\CatchesRefusals;
use Tests\Concerns\RefusesThePackage;
use Tests\Feature\Stubs\FailingPermissionsGrantee;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubMachine;
use Tests\Feature\Stubs\StubTenant;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\TestCase;

/**
 * Feature tests for which of the principals given may take an action in a
 * scope, each decided as `forUser()` and `check()` decide it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PrincipalAccess::class)]
final class PrincipalAccessTest extends TestCase
{
    use ActivatesBreakGlass, ActsAsTenant, CatchesRefusals, RefusesThePackage;

    /** @var string The action asked about. */
    private const string ACTION = 'webhooks:manage';

    /** @var \Tests\Feature\Stubs\StubTenant The parent of the tenant asked about. */
    private StubTenant $organisation;

    /** @var \Tests\Feature\Stubs\StubTenant The tenant asked about. */
    private StubTenant $team;

    /**
     * Put the team below the organisation, declare the action, and resolve each
     * principal as itself, no request's subject in place.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->organisation = self::createTenant('org');
        $this->team         = self::createTenant('team');

        $this->app?->instance(TenantTree::class, (new StubTenantTree)->put(Reference::of($this->team), Reference::of($this->organisation)));

        Permission::create(['name' => self::ACTION]);

        $this->resolveAs([]);
    }

    /**
     * Each principal given is allowed exactly when `forUser()` would allow it
     * the action in the scope: a grant made in an ancestor over its subtree, a
     * platform-wide grant and a break-glass activation allow; a deny, a
     * boundary, an expired grant, an unmet authentication requirement, a
     * context the condition does not match and no grant at all do not.
     *
     * @return void
     */
    public function testThePrincipalsAllowedAreThoseCheckAllows(): void
    {
        self::switchBreakGlass(true);

        $principals = [
            'subtree'  => self::principal('subtree')->givePermission(self::ACTION, tenant: $this->organisation),
            'platform' => self::principal('platform')->givePermission(self::ACTION),
            'denied'   => self::principal('denied')->givePermission(self::ACTION)->attachPolicy(self::policy('deny')),
            'bounded'  => self::principal('bounded')->givePermission(self::ACTION),
            'expired'  => self::principal('expired')->givePermission(self::ACTION, Carbon::now()->addHour()),
            'glass'    => self::principal('glass'),
            'mfa'      => self::principal('mfa')->attachPolicy(self::policy('allow', ['authentication_requirement' => ['authentication' => ['multifactor' => []]]])),
            'reason'   => self::principal('reason')->attachPolicy(self::policy('allow', ['eq' => ['input.reason' => 'rotation']])),
            'nothing'  => self::principal('nothing'),
        ];

        self::boundaries()->set($principals['bounded'], self::policy('allow', [], 'posts:view'));

        $this->travel(2)->hours();

        self::activate($principals['glass'], self::emergencyRole(self::ACTION));

        $allowed = ['subtree', 'platform', 'glass'];

        self::assertSame($allowed, $this->allowedKeys($principals));
        self::assertSame($allowed, $this->checkedKeys($principals));
        self::assertSame([...$allowed, 'reason'], $this->allowedKeys($principals, ['reason' => 'rotation']));
        self::assertSame([...$allowed, 'reason'], $this->checkedKeys($principals, ['reason' => 'rotation']));
    }

    /**
     * A principal is decided as the subject resolver's `forUser()` makes it:
     * through its identity's grants, and, for a machine, under its credential's
     * scopes, which cap it to nothing when they carry none.
     *
     * @return void
     */
    public function testEachPrincipalIsDecidedAsTheResolverMakesIt(): void
    {
        $identity = StubGrantee::create(['id' => 'person'])->givePermission(self::ACTION);
        $alias    = StubGrantee::create(['id' => 'alias']);
        $scoped   = StubMachine::create(['id' => 'svc-scoped'])->givePermission(self::ACTION);
        $unscoped = StubMachine::create(['id' => 'svc-unscoped'])->givePermission(self::ACTION);

        $this->resolveAs([
            'alias'        => static fn (object $user): Subject => new Subject($user, $identity),
            'svc-scoped'   => static fn (object $user): Subject => new Subject($user, $user, scopes: CredentialScopes::of([self::ACTION])),
            'svc-unscoped' => static fn (object $user): Subject => new Subject($user, $user, scopes: CredentialScopes::of([])),
        ]);

        $principals = ['alias' => $alias, 'scoped' => $scoped, 'unscoped' => $unscoped];

        self::assertSame(['alias', 'scoped'], $this->allowedKeys($principals));
        self::assertSame(['alias', 'scoped'], $this->checkedKeys($principals));
    }

    /**
     * A guardrail caps every principal, and a condition on the request's
     * address matches none outside a routed request, where the request's
     * context is absent.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGuardrailAndTheRequestsAbsenceApplyToEveryone(): void
    {
        $holder = self::principal('holder')->givePermission(self::ACTION);
        $office = self::principal('office')->attachPolicy(self::policy('allow', ['ip_in' => ['request.ip' => '10.0.0.0/8']]));

        self::assertSame(['holder'], $this->allowedKeys(['holder' => $holder, 'office' => $office]));
        self::assertSame(['holder'], $this->checkedKeys(['holder' => $holder, 'office' => $office]));

        $admin = self::principal('admin')->givePermission(Permission::create(['name' => 'authorization:guardrail.manage']));

        GuardrailService::instance()?->set(self::policy('deny'), null, ActingContext::for($admin));

        self::assertSame([], $this->allowedKeys(['holder' => $holder]));
        self::assertSame([], $this->checkedKeys(['holder' => $holder]));
    }

    /**
     * The action is decided on the scope's resource, so an allow naming another
     * resource does not count.
     *
     * @return void
     */
    public function testTheActionIsDecidedOnTheScopesResource(): void
    {
        $principals = [
            'first'  => self::principal('first')->attachPolicy(self::policy('allow', resources: ['webhooks:w1'])),
            'second' => self::principal('second')->attachPolicy(self::policy('allow', resources: ['webhooks:w2'])),
        ];

        $scope   = AuthorizationScope::tenant($this->team)->withResource('webhooks:w1');
        $allowed = static fn (object $principal): bool => Authorization::forUser($principal)->can(self::ACTION, 'webhooks:w1');
        $checked = \array_keys(\array_filter($principals, static fn (object $principal): bool => $scope->within(static fn (): bool => $allowed($principal))));

        self::assertSame(['first'], \array_keys(\iterator_to_array(self::access()->allowedAmong($principals, self::ACTION, $scope))));
        self::assertSame(['first'], $checked);
    }

    /**
     * The principals allowed are returned lazily, a chunk at a time, the
     * objects given, keyed and ordered as given, one given twice returned
     * twice; an empty input returns nothing.
     *
     * @return void
     */
    public function testThePrincipalsKeepTheirKeysOrderAndRepeats(): void
    {
        config()->set('authorization.bulk.chunk_size', 1);

        $first  = self::principal('first')->givePermission(self::ACTION);
        $second = self::principal('second');
        $third  = self::principal('third')->givePermission(self::ACTION);

        $read  = new \ArrayObject;
        $given = static function () use ($first, $second, $third, $read): \Generator {
            foreach ([['b', $third], ['a', $first], ['c', $second], ['b', $third], [7, $first]] as [$key, $principal]) {
                $read->append($key);

                yield $key => $principal;
            }
        };

        $pairs = [];

        foreach (self::access()->allowedAmong($given(), self::ACTION, AuthorizationScope::tenant($this->team)) as $key => $principal) {
            $pairs[] = [$key, $principal, \count($read)];
        }

        self::assertSame([['b', $third, 1], ['a', $first, 2], ['b', $third, 4], [7, $first, 5]], $pairs);
        self::assertSame([], \iterator_to_array(self::access()->allowedAmong([], self::ACTION, AuthorizationScope::tenant($this->team))));
    }

    /**
     * What a chunk resolved is dropped once it is decided, even in the
     * request's own scope, so a later check reads it again, while a check
     * outside the call keeps what it resolved.
     *
     * @return void
     */
    public function testWhatAChunkResolvedIsDropped(): void
    {
        $principal = self::principal('holder')->givePermission(self::ACTION, tenant: $this->team);
        $scope     = AuthorizationScope::tenant($this->team);
        $queries   = static function (\Closure $check): int {
            DB::flushQueryLog();
            DB::enableQueryLog();

            $check();

            return \count(DB::getQueryLog());
        };

        $check = static fn (): bool => Authorization::forUser($principal)->can(self::ACTION);

        $scope->within(function () use ($queries, $check, $principal, $scope): void {
            self::assertTrue($check());
            self::assertSame(0, $queries($check));
            self::assertCount(1, \iterator_to_array(self::access()->allowedAmong([$principal], self::ACTION, $scope)));
            self::assertSame(0, $queries($check));

            $this->app?->forgetInstance(ResolutionCache::class);

            self::assertCount(1, \iterator_to_array(self::access()->allowedAmong([$principal], self::ACTION, $scope)));
            self::assertGreaterThan(0, $queries($check));
        });
    }

    /**
     * A chunk size that is not a whole number of at least one is refused.
     *
     * @return void
     */
    public function testAChunkSizeBelowOneIsRefused(): void
    {
        config()->set('authorization.bulk.chunk_size', 0);

        $this->expectException(InvalidAuthorizationConfigException::class);

        self::access()->allowedAmong([], self::ACTION, AuthorizationScope::platform());
    }

    /**
     * Asking records nothing: no last decision and no `DecisionEvaluated`, even
     * with every decision reported.
     *
     * @return void
     */
    public function testAskingRecordsNothing(): void
    {
        config()->set('authorization.events.decisions.allows', 'all');

        $principal = self::principal('holder')->givePermission(self::ACTION);

        Event::fake([DecisionEvaluated::class]);

        self::assertCount(1, \iterator_to_array(self::access()->allowedAmong([$principal], self::ACTION, AuthorizationScope::tenant($this->team))));
        self::assertNull(Authorization::lastDecision());

        Event::assertNotDispatched(DecisionEvaluated::class);
    }

    /**
     * The request's tenant is in place again once each chunk is decided, and
     * when a check throws.
     *
     * @return void
     */
    public function testTheRequestsScopeIsRestored(): void
    {
        $this->actAsTenant($this->organisation);

        $request   = TenantScope::currentTenant();
        $principal = self::principal('holder')->givePermission(self::ACTION, tenant: $this->team);

        foreach (self::access()->allowedAmong([$principal], self::ACTION, AuthorizationScope::tenant($this->team)) as $allowed) {
            self::assertSame($principal, $allowed);
            self::assertSame($request, TenantScope::currentTenant());
        }

        $failing = FailingPermissionsGrantee::create(['id' => 'failing']);
        $thrown  = self::refusalOf(fn (): array => \iterator_to_array(self::access()->allowedAmong([$principal, $failing], self::ACTION, AuthorizationScope::tenant($this->team))));

        self::assertInstanceOf(\RuntimeException::class, $thrown);
        self::assertSame('The permission service is down.', $thrown->getMessage());
        self::assertSame($request, TenantScope::currentTenant());
    }

    /**
     * Asking refuses at once, before anything is iterated, while the package is
     * not healthy.
     *
     * @return void
     */
    public function testAskingRefusesWhileThePackageIsNotHealthy(): void
    {
        $this->refuseThePackage();

        $refusal = self::packageRefusalOf(static fn (): \Generator => self::access()->allowedAmong([], self::ACTION, AuthorizationScope::platform()));

        self::assertSame('allowedAmong', self::guardedBy($refusal));
    }

    /**
     * Return the keys of the principals the service allows the action in the
     * team.
     *
     * @param  array<string, object>  $principals
     * @param  array<string, mixed>  $context
     * @return list<array-key>
     */
    private function allowedKeys(array $principals, array $context = []): array
    {
        return \array_keys(\iterator_to_array(self::access()->allowedAmong($principals, self::ACTION, AuthorizationScope::tenant($this->team), $context)));
    }

    /**
     * Return the keys of the principals `forUser()` allows the action in the
     * team, one check at a time.
     *
     * @param  array<string, object>  $principals
     * @param  array<string, mixed>  $context
     * @return list<array-key>
     */
    private function checkedKeys(array $principals, array $context = []): array
    {
        $scope   = AuthorizationScope::tenant($this->team);
        $allowed = static fn (object $principal): bool => Authorization::forUser($principal)->can(self::ACTION, null, $context);

        return \array_keys(\array_filter($principals, static fn (object $principal): bool => $scope->within(static fn (): bool => $allowed($principal))));
    }

    /**
     * Resolve each principal named as its closure makes it, and every other as
     * itself, with no request's subject.
     *
     * @param  array<string, \Closure(object): \SineMacula\Laravel\Authorization\Subject>  $named
     * @return void
     */
    private function resolveAs(array $named): void
    {
        $this->app?->instance(SubjectResolver::class, new class ($named) implements SubjectResolver {
            /**
             * Create the resolver.
             *
             * @param  array<string, \Closure(object): \SineMacula\Laravel\Authorization\Subject>  $named
             */
            public function __construct(

                /** How each principal named is made a subject. */
                private readonly array $named,
            ) {}

            /**
             * Return no subject, as a queued job has none.
             *
             * @return null
             */
            #[\Override]
            public function resolve(): ?Subject
            {
                return null;
            }

            /**
             * Return the principal as its closure makes it, or as itself.
             *
             * @param  object  $user
             * @return \SineMacula\Laravel\Authorization\Subject
             */
            #[\Override]
            public function forUser(object $user): Subject
            {
                $make = $user instanceof Model ? $this->named[Reference::of($user)->id] ?? null : null;

                return $make === null ? new Subject($user, $user) : $make($user);
            }
        });

        foreach ([ResolvedTenant::class, AuthorizationManager::class, 'authorization'] as $abstract) {
            $this->app?->forgetInstance($abstract);
        }
    }

    /**
     * Create a principal.
     *
     * @param  string  $id
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function principal(string $id): StubGrantee
    {
        return StubGrantee::create(['id' => $id]);
    }

    /**
     * Create a policy of one statement with the effect on the action, or the
     * action given, on the resources given, under the conditions.
     *
     * @param  string  $effect
     * @param  array<string, mixed>  $conditions
     * @param  string  $action
     * @param  list<string>  $resources
     * @return \SineMacula\Laravel\Authorization\Models\Policy
     */
    private static function policy(string $effect, array $conditions = [], string $action = self::ACTION, array $resources = []): Policy
    {
        $statement = ['effect' => $effect, 'actions' => [$action], ...($resources === [] ? [] : ['resources' => $resources])];

        return Policy::create([
            'id'       => (string) Str::uuid(),
            'name'     => Str::random(8),
            'document' => ['statements' => [$conditions === [] ? $statement : [...$statement, 'conditions' => $conditions]]],
        ]);
    }

    /**
     * Return the boundary service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\BoundaryService
     */
    private static function boundaries(): BoundaryService
    {
        return app(BoundaryService::class);
    }

    /**
     * Return the service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\PrincipalAccess
     */
    private static function access(): PrincipalAccess
    {
        return app(PrincipalAccess::class);
    }
}
