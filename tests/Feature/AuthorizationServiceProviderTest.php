<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Config\Repository as ConfigRepositoryImplementation;
use Illuminate\Console\Application as ConsoleApplication;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate as GateContract;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Http\Kernel as HttpKernelContract;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Events\Dispatcher;
use Illuminate\Foundation\Application;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Routing\Router;
use Illuminate\Support\Arr;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use Illuminate\Translation\Translator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\AuthorizationManager;
use SineMacula\Laravel\Authorization\AuthorizationServiceProvider;
use SineMacula\Laravel\Authorization\Cache\Resolution;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Context\CheckContextFactory;
use SineMacula\Laravel\Authorization\Context\ClockEnvironmentContext;
use SineMacula\Laravel\Authorization\Context\DeclaredContextKeyCatalogue;
use SineMacula\Laravel\Authorization\Context\GuardAuthenticationContext;
use SineMacula\Laravel\Authorization\Context\RoutedRequestContext;
use SineMacula\Laravel\Authorization\Contracts\ActionCatalogue;
use SineMacula\Laravel\Authorization\Contracts\AuthenticationContext;
use SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker;
use SineMacula\Laravel\Authorization\Contracts\ConsoleSubjectResolver;
use SineMacula\Laravel\Authorization\Contracts\ContextKeyCatalogue;
use SineMacula\Laravel\Authorization\Contracts\EnvironmentContext;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Contracts\GrantUsageStore;
use SineMacula\Laravel\Authorization\Contracts\IdentityDirectory;
use SineMacula\Laravel\Authorization\Contracts\PolicyResolver;
use SineMacula\Laravel\Authorization\Contracts\PolicyStore;
use SineMacula\Laravel\Authorization\Contracts\RequestContext;
use SineMacula\Laravel\Authorization\Contracts\ResourceTenantResolver;
use SineMacula\Laravel\Authorization\Contracts\SessionPolicySource;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Diagnostics\ContainerState;
use SineMacula\Laravel\Authorization\Diagnostics\DiagnosticMode;
use SineMacula\Laravel\Authorization\Diagnostics\Enums\Origin;
use SineMacula\Laravel\Authorization\Diagnostics\Enums\PackageStatus;
use SineMacula\Laravel\Authorization\Diagnostics\PackageState;
use SineMacula\Laravel\Authorization\Diagnostics\SeamClassifier;
use SineMacula\Laravel\Authorization\Enums\ContextKeyType;
use SineMacula\Laravel\Authorization\Evaluation\DecisionPipeline;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\LastDecisionStore;
use SineMacula\Laravel\Authorization\Evaluation\MandatoryRequirements;
use SineMacula\Laravel\Authorization\Evaluation\Policy as EvaluationPolicy;
use SineMacula\Laravel\Authorization\Evaluation\PolicyEvaluator;
use SineMacula\Laravel\Authorization\Events\DecisionEvaluated;
use SineMacula\Laravel\Authorization\Exceptions\AuthorizationException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Hooks\GrantHooks;
use SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantHooks;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantRemovalHooks;
use SineMacula\Laravel\Authorization\Http\Middleware\AuthorizeAction;
use SineMacula\Laravel\Authorization\Http\Middleware\RequirePermission;
use SineMacula\Laravel\Authorization\Http\Middleware\RequireRole;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Preview\Previewing;
use SineMacula\Laravel\Authorization\Query\SchemaInspector;
use SineMacula\Laravel\Authorization\Registrars\BladeDirectiveRegistrar;
use SineMacula\Laravel\Authorization\Registrars\GateRegistrar;
use SineMacula\Laravel\Authorization\Registrars\PendingRegistration;
use SineMacula\Laravel\Authorization\Registrars\QueryScopeRegistrar;
use SineMacula\Laravel\Authorization\Resolvers\AuthGuardSubjectResolver;
use SineMacula\Laravel\Authorization\Resolvers\DeclaredResourceTenant;
use SineMacula\Laravel\Authorization\Resolvers\DefaultPolicyResolver;
use SineMacula\Laravel\Authorization\Resolvers\FlatTenantTree;
use SineMacula\Laravel\Authorization\Resolvers\GuardUserIdentityDirectory;
use SineMacula\Laravel\Authorization\Resolvers\NoResourceTenant;
use SineMacula\Laravel\Authorization\Resolvers\NoSessionPolicy;
use SineMacula\Laravel\Authorization\Resolvers\ReferenceSubjectResolver;
use SineMacula\Laravel\Authorization\Resolvers\RefusingRequirementChecker;
use SineMacula\Laravel\Authorization\Reviews\AccessReview;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\ApplicationAccess;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\BreakGlassService;
use SineMacula\Laravel\Authorization\Services\GrantScopeQuery;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\GuardrailService;
use SineMacula\Laravel\Authorization\Services\HeldActionQuery;
use SineMacula\Laravel\Authorization\Services\PermissionService;
use SineMacula\Laravel\Authorization\Services\PolicyService;
use SineMacula\Laravel\Authorization\Services\PrincipalAccess;
use SineMacula\Laravel\Authorization\Services\ResourcePolicyService;
use SineMacula\Laravel\Authorization\Services\RoleExclusionService;
use SineMacula\Laravel\Authorization\Services\RoleGrantQuery;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\DeclaredAbilities;
use SineMacula\Laravel\Authorization\Support\DeclaredActionCatalogue;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use SineMacula\Laravel\Authorization\Support\SessionScopes;
use Tests\Concerns\ReadsDispatchedEvents;
use Tests\Feature\Stubs\AuthenticatableGrantee;
use Tests\Feature\Stubs\CatalogueReadingProvider;
use Tests\Feature\Stubs\CustomRoleMiddlewareDouble;
use Tests\Feature\Stubs\DeferredBindingProvider;
use Tests\Feature\Stubs\Enums\PermissionEnum;
use Tests\Feature\Stubs\FixedConsoleSubjectResolver;
use Tests\Feature\Stubs\FixedResourceTenantResolver;
use Tests\Feature\Stubs\InjectedRequirementChecker;
use Tests\Feature\Stubs\LateAuthenticationContextProvider;
use Tests\Feature\Stubs\PermissiveActionCatalogue;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubPolicyStore;
use Tests\Feature\Stubs\StubSessionPolicySource;
use Tests\Feature\Stubs\StubSubjectResolver;
use Tests\Feature\Stubs\StubTenant;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\Feature\Stubs\SwitchableSubjectResolver;
use Tests\Fixtures\GrantHooks\RecordingGrantHook;
use Tests\Fixtures\GrantHooks\RefusingGrantHook;
use Tests\Fixtures\GrantScope\ListedIdentityDirectory;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\TestCase;

/**
 * Feature coverage for the service provider's request and job lifetimes and its
 * language-file wiring.
 *
 * Every binding that holds state for one request or job is bound with
 * `scoped()`, so a queue worker running job after job in one container, and
 * Octane running request after request on cloned sandboxes, never see another
 * job's or request's tenant, cached grants or last decision. The package's
 * language lines load under the `authorization` namespace, publish under the
 * `authorization-lang` tag, and reach the manager through the translator it is
 * given.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(AuthorizationServiceProvider::class)]
#[CoversClass(GateRegistrar::class)]
#[CoversClass(BladeDirectiveRegistrar::class)]
#[CoversClass(TenantScope::class)]
#[CoversClass(ResolvedTenant::class)]
#[CoversClass(ResolutionCache::class)]
#[CoversClass(LastDecisionStore::class)]
#[CoversClass(AuthorizationManager::class)]
final class AuthorizationServiceProviderTest extends TestCase
{
    use ReadsDispatchedEvents;

    /** @var list<class-string> Each seam the package gives a default for. */
    private const array DEFAULT_SEAMS = [
        SubjectResolver::class,
        TenantTree::class,
        IdentityDirectory::class,
        ResourceTenantResolver::class,
        AuthenticationRequirementChecker::class,
        SessionPolicySource::class,
        PolicyResolver::class,
        ActionCatalogue::class,
        ContextKeyCatalogue::class,
        AuthenticationContext::class,
        RequestContext::class,
        EnvironmentContext::class,
        GrantHook::class,
        GrantUsageStore::class,
        ConsoleSubjectResolver::class,
    ];

    /**
     * Configure the switchable subject resolver, as an application configures
     * its own, and register the provider again so the binding uses it.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.subject_resolver', SwitchableSubjectResolver::class);

        (new AuthorizationServiceProvider($app))->register();
    }

    /**
     * Reset the switchable tenant and the clock.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        SwitchableSubjectResolver::$tenant = null;
        DeferredBindingProvider::$objects  = [];
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * Every binding that holds request or job state is shared within a job and
     * rebuilt for the next one.
     *
     * @return void
     */
    public function testRequestStateBindingsAreRebuiltForEachJob(): void
    {
        $app = $this->application();
        $app->forgetExtenders(ActionCatalogue::class);

        $abstracts = [
            ActionCatalogue::class,
            SubjectResolver::class,
            TenantTree::class,
            IdentityDirectory::class,
            ResourceTenantResolver::class,
            AuthenticationRequirementChecker::class,
            SessionPolicySource::class,
            SessionScopes::class,
            ResolvedTenant::class,
            ResolutionCache::class,
            PolicyResolver::class,
            LastDecisionStore::class,
            PolicyEvaluator::class,
            AuthenticationContext::class,
            RequestContext::class,
            EnvironmentContext::class,
            CheckContextFactory::class,
            DeclaredAbilities::class,
            'authorization',
            AuthorizationManager::class,
            Previewing::class,
            BreakGlassActivations::class,
        ];

        foreach ($abstracts as $abstract) {
            $first = $app->make($abstract);

            self::assertIsObject($first);
            self::assertSame($first, $app->make($abstract), "{$abstract} should be shared within a job.");

            $this->startNextJob();

            self::assertNotSame($first, $app->make($abstract), "{$abstract} should be rebuilt for the next job.");
        }

        self::assertSame($app->make('authorization'), $app->make(AuthorizationManager::class));
    }

    /**
     * The configured policy store is shared within a job and rebuilt for the
     * next one, so any state it keeps ends with the job.
     *
     * @return void
     */
    public function testConfiguredPolicyStoreIsRebuiltForEachJob(): void
    {
        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.policy_store', StubPolicyStore::class);

        (new AuthorizationServiceProvider($app))->register();

        $first = $app->make(PolicyStore::class);

        self::assertInstanceOf(StubPolicyStore::class, $first);
        self::assertSame($first, $app->make(PolicyStore::class));

        $this->startNextJob();

        $next = $app->make(PolicyStore::class);

        self::assertInstanceOf(StubPolicyStore::class, $next);
        self::assertNotSame($first, $next);
    }

    /**
     * A resolver contract the application binds itself, after the package
     * registered its defaults, survives the reset between jobs and is the one
     * the next job's manager is built with.
     *
     * @return void
     */
    public function testApplicationBoundResolversSurviveTheJobReset(): void
    {
        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.policy_store', StubPolicyStore::class);

        (new AuthorizationServiceProvider($app))->register();

        $bound = [
            SubjectResolver::class        => new StubSubjectResolver,
            PolicyStore::class            => new StubPolicyStore,
            PolicyResolver::class         => new DefaultPolicyResolver,
            ResourceTenantResolver::class => new FixedResourceTenantResolver,
        ];

        foreach ($bound as $contract => $instance) {
            $app->instance($contract, $instance);
        }

        $this->startNextJob();

        foreach ($bound as $contract => $instance) {
            self::assertSame($instance, $app->make($contract), "{$contract} bound by the application should survive the reset.");
        }

        $manager  = $app->make(AuthorizationManager::class);
        $pipeline = (new \ReflectionProperty($manager, 'pipeline'))->getValue($manager);

        self::assertInstanceOf(DecisionPipeline::class, $pipeline);
        self::assertSame($bound[SubjectResolver::class], (new \ReflectionProperty($manager, 'subjectResolver'))->getValue($manager));
        self::assertSame($bound[PolicyResolver::class], (new \ReflectionProperty($pipeline, 'policyResolver'))->getValue($pipeline));
    }

    /**
     * Provide every seam with a default of the package's own, the context key
     * catalogue included, with each way of binding it.
     *
     * @return iterable<string, array{class-string, string}>
     */
    public static function seamBindingProvider(): iterable
    {
        $seams = [...\array_column(\iterator_to_array(self::defaultedSeamProvider()), 0), ContextKeyCatalogue::class];

        foreach ($seams as $seam) {
            foreach (['bind', 'singleton', 'scoped', 'instance'] as $method) {
                yield "{$seam} by {$method}" => [$seam, $method];
            }
        }
    }

    /**
     * A binding a sibling package or the application makes before the package
     * registers stands, however it was made.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @return void
     */
    #[DataProvider('seamBindingProvider')]
    public function testABindingMadeBeforeRegistrationStands(string $contract, string $method): void
    {
        $app   = $this->unboundSeam($contract);
        $bound = self::createStub($contract);

        self::bindBy($app, $method, $contract, $bound);

        (new AuthorizationServiceProvider($app))->register();

        self::assertSame($bound, $app->make($contract));
    }

    /**
     * A binding made after the package registered replaces its default, however
     * it was made.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @return void
     */
    #[DataProvider('seamBindingProvider')]
    public function testABindingMadeAfterRegistrationReplacesTheDefault(string $contract, string $method): void
    {
        $app   = $this->unboundSeam($contract);
        $bound = self::createStub($contract);

        (new AuthorizationServiceProvider($app))->register();

        self::bindBy($app, $method, $contract, $bound);

        self::assertSame($bound, $app->make($contract));
    }

    /**
     * Provide every contract the package binds as a default an application or
     * sibling package may own, by its scoped default.
     *
     * @return iterable<string, array{class-string}>
     */
    public static function seamProvider(): iterable
    {
        $seams = [
            SubjectResolver::class,
            TenantTree::class,
            IdentityDirectory::class,
            GrantHook::class,
            ConsoleSubjectResolver::class,
            ResourceTenantResolver::class,
            PolicyStore::class,
            PolicyResolver::class,
            ActionCatalogue::class,
            AuthenticationRequirementChecker::class,
            SessionPolicySource::class,
            AuthenticationContext::class,
            RequestContext::class,
            EnvironmentContext::class,
        ];

        foreach ($seams as $seam) {
            yield $seam => [$seam];
        }
    }

    /**
     * A seam nothing else binds resolves the package's default, through the
     * package-owned key that holds it.
     *
     * @param  class-string  $contract
     * @return void
     */
    #[DataProvider('seamProvider')]
    public function testAnUnboundSeamGetsTheDefault(string $contract): void
    {
        $app = $this->unboundSeam($contract);

        (new AuthorizationServiceProvider($app))->register();

        $resolved = $app->make($contract);

        self::assertInstanceOf($contract, $resolved);
        self::assertSame($app->make("authorization.default:{$contract}"), $resolved);
    }

    /**
     * Provide every seam the package has a default of its own for, which is
     * every seam but the policy store: the package has no store, and binds the
     * configured one over an earlier binding.
     *
     * @return iterable<string, array{class-string}>
     */
    public static function defaultedSeamProvider(): iterable
    {
        foreach (self::seamProvider() as $name => $seam) {
            if ($seam === [PolicyStore::class]) {
                continue;
            }

            yield $name => $seam;
        }
    }

    /**
     * The default stays reachable under the package-owned key when a binding
     * made before registration stands on the contract.
     *
     * @param  class-string  $contract
     * @return void
     */
    #[DataProvider('defaultedSeamProvider')]
    public function testTheDefaultStaysReachableBesideABindingThatStands(string $contract): void
    {
        $app   = $this->unboundSeam($contract);
        $bound = self::createStub($contract);

        $app->instance($contract, $bound);

        (new AuthorizationServiceProvider($app))->register();

        self::assertSame($bound, $app->make($contract));
        self::assertInstanceOf($contract, $app->make("authorization.default:{$contract}"));
        self::assertNotSame($bound, $app->make("authorization.default:{$contract}"));
    }

    /**
     * With nothing else bound, the context key catalogue is the package's
     * declared catalogue.
     *
     * @return void
     */
    public function testAnUnboundContextKeyCatalogueGetsTheDeclaredOne(): void
    {
        $app = $this->unboundSeam(ContextKeyCatalogue::class);

        (new AuthorizationServiceProvider($app))->register();

        self::assertInstanceOf(DeclaredContextKeyCatalogue::class, $app->make(ContextKeyCatalogue::class));
    }

    /**
     * Provide every seam the configuration names a class for, with each way of
     * binding it, the configuration that names a class other than the package's
     * default for it, and the class it then resolves: the configured class, or
     * the declared resolver around the configured resource tenant resolver. The
     * grant hooks, run before whatever the contract resolves to rather than
     * replacing it, are tested in `Feature\Hooks\ListedGrantHooksTest`.
     *
     * @return iterable<string, array{class-string, string, class-string, class-string, string}>
     */
    public static function configuredSeamBindingProvider(): iterable
    {
        foreach (self::configuredSeams() as $seam => [$key, , $configured]) {
            $class = $seam === ResourceTenantResolver::class ? DeclaredResourceTenant::class : $configured;

            foreach (['bind', 'singleton', 'scoped', 'instance'] as $method) {
                yield "{$seam} by {$method}" => [$seam, $key, $configured, $class, $method];
            }
        }
    }

    /**
     * A class the configuration names in place of the package's default
     * replaces a binding a sibling package made before the package registered,
     * however it was made, and is reached through the package-owned key.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $configured
     * @param  class-string  $class
     * @param  string  $method
     * @return void
     */
    #[DataProvider('configuredSeamBindingProvider')]
    public function testAConfiguredClassReplacesABindingMadeBeforeRegistration(string $contract, string $key, string $configured, string $class, string $method): void
    {
        $app   = $this->configuredSeam($contract, $key, $configured);
        $bound = self::registerOverABinding($app, $method, $contract);

        $resolved = $app->make($contract);

        self::assertNotSame($bound, $resolved);
        self::assertInstanceOf($class, $resolved);
        self::assertSame($app->make("authorization.default:{$contract}"), $resolved);
    }

    /**
     * A binding made after the package registered replaces the class the
     * configuration names, however it was made.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $configured
     * @param  class-string  $class
     * @param  string  $method
     * @return void
     */
    #[DataProvider('configuredSeamBindingProvider')]
    public function testABindingMadeAfterRegistrationReplacesTheConfiguredClass(string $contract, string $key, string $configured, string $class, string $method): void
    {
        $app   = $this->configuredSeam($contract, $key, $configured);
        $bound = self::createStub($contract);

        (new AuthorizationServiceProvider($app))->register();

        self::assertInstanceOf($class, $app->make($contract));

        self::bindBy($app, $method, $contract, $bound);

        self::assertSame($bound, $app->make($contract));
    }

    /**
     * Provide every seam the configuration names a class for that the package
     * has a default for, with the configuration naming that default.
     *
     * @return iterable<string, array{class-string, string, class-string}>
     */
    public static function configuredDefaultProvider(): iterable
    {
        foreach (self::configuredSeams() as $seam => [$key, $default]) {
            if ($default === null) {
                continue;
            }

            yield $seam => [$seam, $key, $default];
        }
    }

    /**
     * Configuration that names the package's own default leaves a binding made
     * before the package registered standing.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $default
     * @return void
     */
    #[DataProvider('configuredDefaultProvider')]
    public function testConfiguringTheDefaultLeavesAnEarlierBindingStanding(string $contract, string $key, string $default): void
    {
        $app   = $this->configuredSeam($contract, $key, $default);
        $bound = self::registerOverABinding($app, 'instance', $contract);

        self::assertSame($bound, $app->make($contract));
    }

    /**
     * Provide every seam the configuration names a class for, with its key.
     *
     * @return iterable<string, array{class-string, string}>
     */
    public static function configuredKeyProvider(): iterable
    {
        foreach (self::configuredSeams() as $seam => [$key]) {
            yield $seam => [$seam, $key];
        }
    }

    /**
     * Configuration that names nothing for a seam leaves a binding made before
     * the package registered standing.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @return void
     */
    #[DataProvider('configuredKeyProvider')]
    public function testNoConfigurationLeavesAnEarlierBindingStanding(string $contract, string $key): void
    {
        $app = $this->unboundSeam($contract);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);

        /** @var array<string, mixed> $authorization */
        $authorization = $config->get('authorization');

        Arr::forget($authorization, $key);

        $config->set('authorization', $authorization);

        self::assertFalse($config->has("authorization.{$key}"));

        $bound = self::registerOverABinding($app, 'instance', $contract);

        self::assertSame($bound, $app->make($contract));
    }

    /**
     * Provide every seam the configuration names a class for, the configuration
     * that names a class other than the package's default for it, and the class
     * it then resolves.
     *
     * @return iterable<string, array{class-string, string, class-string, class-string}>
     */
    public static function configuredSeamProvider(): iterable
    {
        foreach (self::configuredSeamBindingProvider() as [$seam, $key, $configured, $class, $method]) {
            if ($method !== 'bind') {
                continue;
            }

            yield $seam => [$seam, $key, $configured, $class];
        }
    }

    /**
     * A class the configuration names replaces the binding of a deferred
     * provider the application knows of when the package registers: the
     * provider is loaded first, and its binding replaced.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $configured
     * @param  class-string  $class
     * @return void
     */
    #[DataProvider('configuredSeamProvider')]
    public function testAConfiguredClassReplacesADeferredProvidersBinding(string $contract, string $key, string $configured, string $class): void
    {
        $app   = $this->configuredSeam($contract, $key, $configured);
        $bound = self::deferBinding($app, $contract);

        (new AuthorizationServiceProvider($app))->register();

        self::assertTrue($app->providerIsLoaded(DeferredBindingProvider::class));

        $resolved = $app->make($contract);

        self::assertNotSame($bound, $resolved);
        self::assertInstanceOf($class, $resolved);
    }

    /**
     * A seam the configuration leaves to the package's default leaves a
     * deferred provider that binds it deferred, and its binding stands once the
     * seam is resolved.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $default
     * @return void
     */
    #[DataProvider('configuredDefaultProvider')]
    public function testADeferredProviderOfASeamLeftToItsDefaultStaysDeferred(string $contract, string $key, string $default): void
    {
        $app   = $this->configuredSeam($contract, $key, $default);
        $bound = self::deferBinding($app, $contract);

        (new AuthorizationServiceProvider($app))->register();

        self::assertFalse($app->providerIsLoaded(DeferredBindingProvider::class));
        self::assertSame($bound, $app->make($contract));
    }

    /**
     * The application learns of the deferred providers of its configuration and
     * of package discovery only once it has registered every eager provider, so
     * a class the configuration names replaces the binding of one it learns of
     * after the package registered as it boots.
     *
     * @return void
     */
    public function testAConfiguredClassReplacesADeferredProvidersBindingAsTheApplicationBoots(): void
    {
        $app = self::freshApplication();

        try {
            (new AuthorizationServiceProvider($app))->register();

            $bound = self::deferBinding($app, SubjectResolver::class);

            $app->boot();

            self::assertTrue($app->providerIsLoaded(DeferredBindingProvider::class));

            $resolved = $app->make(SubjectResolver::class);

            self::assertNotSame($bound, $resolved);
            self::assertInstanceOf(StubSubjectResolver::class, $resolved);
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * A binding made after the package registered still replaces the class the
     * configuration names once the application boots, when no deferred provider
     * binds the seam.
     *
     * @return void
     */
    public function testABindingMadeAfterRegistrationStandsOnceTheApplicationBoots(): void
    {
        $app = self::freshApplication();

        try {
            (new AuthorizationServiceProvider($app))->register();

            $bound = self::createStub(SubjectResolver::class);

            $app->instance(SubjectResolver::class, $bound);
            $app->boot();

            self::assertSame($bound, $app->make(SubjectResolver::class));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Provide the seams whose rebinding empties the resolution cache's memo,
     * with each way of binding them and a configuration that names no class for
     * the seam, so a binding made before registration stands.
     *
     * @return iterable<string, array{class-string, string, array<string, class-string>}>
     */
    public static function watchedSeamBindingProvider(): iterable
    {
        $configurations = [
            SubjectResolver::class => [],
            TenantTree::class      => ['subject_resolver' => StubSubjectResolver::class],
        ];

        foreach ($configurations as $seam => $configuration) {
            foreach (['bind', 'singleton', 'scoped', 'instance'] as $method) {
                yield "{$seam} by {$method}" => [$seam, $method, $configuration];
            }
        }
    }

    /**
     * A subject resolver or tenant tree a sibling package bound before the
     * package registered, however it was bound, is not resolved while it
     * registers, and rebinding it once it has been resolved still empties the
     * resolution cache's memo.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @param  array<string, class-string>  $configuration
     * @return void
     */
    #[DataProvider('watchedSeamBindingProvider')]
    public function testRebindingASeamBoundBeforeRegistrationEmptiesTheMemo(string $contract, string $method, array $configuration): void
    {
        $app = self::freshApplication($configuration);

        try {
            $bound = self::registerOverABinding($app, $method, $contract);

            self::assertSame($method === 'instance', $app->resolved($contract));
            self::assertSame($bound, $app->make($contract));
            self::assertSame(2, self::resolutionsAcrossARebinding($app, $contract));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Each Octane sandbox cloned from the application watches a seam a sibling
     * package bound before the package registered in its own right, so a
     * rebinding in the first request it is resolved in empties that request's
     * memo, and the seam is never resolved on the application itself.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @param  array<string, class-string>  $configuration
     * @return void
     */
    #[DataProvider('watchedSeamBindingProvider')]
    public function testRebindingInAnOctaneSandboxEmptiesItsMemo(string $contract, string $method, array $configuration): void
    {
        $app = self::freshApplication($configuration);

        try {
            self::registerOverABinding($app, $method, $contract);
            self::assertEachSandboxEmptiesItsMemo($app, $contract);
            self::assertSame($method === 'instance', $app->resolved($contract));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Provide the seams whose rebinding empties the resolution cache's memo,
     * with each way of binding them and a configuration that names a class
     * other than the package's default for the seam.
     *
     * @return iterable<string, array{class-string, string, array<string, class-string>, class-string}>
     */
    public static function configuredWatchedSeamBindingProvider(): iterable
    {
        $configurations = [
            SubjectResolver::class => [['subject_resolver' => StubSubjectResolver::class], StubSubjectResolver::class],
            TenantTree::class      => [['subject_resolver' => StubSubjectResolver::class, 'tenant_tree' => StubTenantTree::class], StubTenantTree::class],
        ];

        foreach ($configurations as $seam => [$configuration, $class]) {
            foreach (['bind', 'singleton', 'scoped', 'instance'] as $method) {
                yield "{$seam} by {$method}" => [$seam, $method, $configuration, $class];
            }
        }
    }

    /**
     * A subject resolver or tenant tree the configuration names in place of one
     * a sibling package bound before the package registered is not resolved
     * while it registers, and rebinding it once it has been resolved still
     * empties the resolution cache's memo.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @param  array<string, class-string>  $configuration
     * @param  class-string  $class
     * @return void
     */
    #[DataProvider('configuredWatchedSeamBindingProvider')]
    public function testRebindingASeamConfiguredOverAnEarlierBindingEmptiesTheMemo(string $contract, string $method, array $configuration, string $class): void
    {
        $app = self::freshApplication($configuration);

        try {
            self::registerOverABinding($app, $method, $contract);

            self::assertFalse($app->resolved($contract));
            self::assertInstanceOf($class, $app->make($contract));
            self::assertSame(2, self::resolutionsAcrossARebinding($app, $contract));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Each Octane sandbox cloned from the application watches a seam the
     * configuration names a class for in place of one a sibling package bound
     * before the package registered, so a rebinding in the first request it is
     * resolved in empties that request's memo, and the seam is never resolved
     * on the application itself.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @param  array<string, class-string>  $configuration
     * @param  class-string  $class
     * @return void
     */
    #[DataProvider('configuredWatchedSeamBindingProvider')]
    public function testRebindingAConfiguredSeamInAnOctaneSandboxEmptiesItsMemo(string $contract, string $method, array $configuration, string $class): void
    {
        $app = self::freshApplication($configuration);

        try {
            self::registerOverABinding($app, $method, $contract);
            self::assertEachSandboxEmptiesItsMemo($app, $contract);
            self::assertFalse($app->resolved($contract));
            self::assertInstanceOf($class, (clone $app)->make($contract));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Provide the seams whose rebinding empties the resolution cache's memo.
     *
     * @return iterable<string, array{class-string}>
     */
    public static function watchedSeamProvider(): iterable
    {
        yield SubjectResolver::class => [SubjectResolver::class];
        yield TenantTree::class => [TenantTree::class];
    }

    /**
     * A seam nothing bound before the package registered is watched as it
     * registers, so its first resolution resolves it once, through the
     * package-owned key and the contract, and rebinding it empties the memo.
     *
     * @param  class-string  $contract
     * @return void
     */
    #[DataProvider('watchedSeamProvider')]
    public function testAnUnboundSeamIsWatchedWithoutResolvingItAgain(string $contract): void
    {
        $app = self::freshApplication();

        try {
            (new AuthorizationServiceProvider($app))->register();
            self::bootPackage($app);

            $resolutions = new \ArrayObject;

            $app->resolving($contract, static function () use ($resolutions): void {
                $resolutions->append(true);
            });

            $app->make($contract);

            self::assertCount(2, $resolutions);
            self::assertSame(2, self::resolutionsAcrossARebinding($app, $contract));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Resolving a class that implements a seam a sibling package bound before
     * the package registered starts no watch, so the seam itself is not
     * resolved.
     *
     * @return void
     */
    public function testResolvingAnImplementationDoesNotResolveTheSeam(): void
    {
        $app = self::freshApplication([]);

        try {
            $builds = new \ArrayObject;

            $app->bind(SubjectResolver::class, static function () use ($builds): StubSubjectResolver {
                $builds->append(true);

                return new StubSubjectResolver;
            });

            (new AuthorizationServiceProvider($app))->register();

            $app->make(StubSubjectResolver::class);

            self::assertCount(0, $builds);
            self::assertFalse($app->resolved(SubjectResolver::class));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * A seam a sibling package bound before the package registered and resolved
     * with parameters starts no watch, since the watch would resolve it again
     * without them, and the next resolution without parameters starts it.
     *
     * @return void
     */
    public function testAResolutionWithParametersStartsNoWatch(): void
    {
        $app = self::freshApplication([]);

        try {
            $app->bind(SubjectResolver::class, static fn (Application $app, array $parameters): StubSubjectResolver => new StubSubjectResolver(
                $parameters['subject'] ?? self::fail('The resolver was resolved without its subject.'),
            ));

            (new AuthorizationServiceProvider($app))->register();
            self::bootPackage($app);

            self::assertInstanceOf(StubSubjectResolver::class, $app->make(SubjectResolver::class, ['subject' => new \stdClass]));

            $app->instance(SubjectResolver::class, new StubSubjectResolver);

            self::assertSame(2, self::resolutionsAcrossARebinding($app, SubjectResolver::class));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Rebinding a seam before anything resolved the resolution cache builds no
     * cache to empty, whether the seam was bound before the package registered
     * or not.
     *
     * @return void
     */
    public function testRebindingBeforeTheCacheIsResolvedBuildsNoCache(): void
    {
        $app = self::freshApplication();

        try {
            $app->instance(TenantTree::class, self::createStub(TenantTree::class));

            (new AuthorizationServiceProvider($app))->register();
            $app->boot();

            $app->make(SubjectResolver::class);
            $app->make(TenantTree::class);
            $app->instance(SubjectResolver::class, new StubSubjectResolver);
            $app->instance(TenantTree::class, self::createStub(TenantTree::class));

            self::assertFalse($app->resolved(ResolutionCache::class));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * The authentication context a provider registering after the package binds
     * is the one whose namespaces and assurance keys the catalogue reads, even
     * when another provider resolved the catalogue before it registered.
     *
     * @return void
     */
    public function testTheCatalogueReadsTheContextOfAProviderRegisteringLater(): void
    {
        $app = new Application(\dirname(__DIR__, 2));

        try {
            $app->instance('config', new ConfigRepositoryImplementation(['authorization' => ['context' => ['keys' => [
                'mfa' => ['level' => 'number'],
                'sso' => ['provider_name' => 'string', 'tenant' => 'string'],
            ]]]]));

            $app->register(new AuthorizationServiceProvider($app));
            $app->register(new CatalogueReadingProvider($app));
            $app->register(new LateAuthenticationContextProvider($app, ['level', 'provider_*']));

            $catalogue = $app->make(ContextKeyCatalogue::class);

            self::assertFalse($catalogue->permits('mfa.level', 'eq'));
            self::assertFalse($catalogue->permits('sso.provider_name', 'eq'));
            self::assertTrue($catalogue->permits('sso.tenant', 'eq'));
            self::assertTrue($catalogue->permits('mfa.enrolled', 'bool'));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Provide keys a provider declares again as untestable while providers
     * register: an assurance key of `authentication`, and one of a namespace
     * only the context a later provider binds contributes.
     *
     * @return iterable<string, array{array<string, \SineMacula\Laravel\Authorization\Enums\ContextKeyType>}>
     */
    public static function redeclarationProvider(): iterable
    {
        yield 'an authentication key' => [['authentication.amr' => ContextKeyType::LIST]];
        yield 'a key of a later namespace' => [['mfa.level' => ContextKeyType::NUMBER]];
    }

    /**
     * A key a provider declares again with another testability while providers
     * register reads no authentication context, so the catalogue reads the one
     * a provider registering later binds: an assurance key of a namespace it
     * contributes stays untestable, and one declared again before it was bound
     * is accepted.
     *
     * @param  array<string, \SineMacula\Laravel\Authorization\Enums\ContextKeyType>  $untestable
     * @return void
     */
    #[DataProvider('redeclarationProvider')]
    public function testRedeclaringAKeyWhileProvidersRegisterReadsTheLaterContext(array $untestable): void
    {
        $app = new Application(\dirname(__DIR__, 2));

        try {
            $config = new ConfigRepositoryImplementation(['authorization' => ['context' => ['keys' => [
                'authentication' => ['amr' => 'list'],
                'mfa'            => ['factor_types' => 'list', 'level' => 'number'],
            ]]]]);

            $app->instance('config', $config);
            $app->instance(ConfigRepository::class, $config);
            $app->instance(AuthFactory::class, self::createStub(AuthFactory::class));

            $app->register(new AuthorizationServiceProvider($app));
            $app->register(new CatalogueReadingProvider($app, $untestable));
            $app->register(new LateAuthenticationContextProvider($app, ['factor_types', 'level']));

            $catalogue = $app->make(ContextKeyCatalogue::class);

            self::assertFalse($catalogue->find('mfa.factor_types')?->isTestable);
            self::assertFalse($catalogue->find('mfa.level')?->isTestable);
            self::assertFalse($catalogue->find('authentication.amr')?->isTestable);
            self::assertTrue($catalogue->permits('mfa.enrolled', 'eq'));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * The boot-time validation reads the authentication context a provider
     * registering after the package binds, so its malformed assurance keys are
     * refused at boot.
     *
     * @return void
     */
    public function testBootValidatesTheContextOfAProviderRegisteringLater(): void
    {
        $app = new Application(\dirname(__DIR__, 2));

        try {
            $app->instance('config', new ConfigRepositoryImplementation([
                'authorization' => [],
                'auth'          => ['guards' => ['web' => ['driver' => 'session']]],
                'database'      => ['default' => 'testing', 'connections' => ['testing' => ['driver' => 'sqlite']]],
            ]));

            $app->register(new AuthorizationServiceProvider($app));
            $app->register(new LateAuthenticationContextProvider($app, ['provider.*']));

            $this->expectException(InvalidAuthorizationConfigException::class);
            $this->expectExceptionMessage('declares the assurance key \'provider.*\'');

            $app->boot();
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Provide an authorization configuration that is not an array, with whether
     * the application's configuration is cached, which skips merging the
     * package's defaults.
     *
     * @return iterable<string, array{mixed, bool}>
     */
    public static function malformedRootProvider(): iterable
    {
        foreach (['null' => null, 'a string' => 'authorization', 'an int' => 5] as $name => $root) {
            yield "{$name}, not cached" => [$root, false];
            yield "{$name}, cached" => [$root, true];
        }
    }

    /**
     * An authorization configuration that is not an array does not fail the
     * package's registration, merging the defaults into it or reading a seam
     * from it; it is kept as it is, and the boot refuses it, naming it.
     *
     * @param  mixed  $root
     * @param  bool  $isCached
     * @return void
     */
    #[DataProvider('malformedRootProvider')]
    public function testAConfigThatIsNotAnArrayIsRefusedAtBoot(mixed $root, bool $isCached): void
    {
        $base = $isCached ? self::cachedBasePath() : \dirname(__DIR__, 2);
        $app  = new Application($base);

        try {
            $app->instance('config', new ConfigRepositoryImplementation(['authorization' => $root]));

            self::assertSame($isCached, $app->configurationIsCached());

            $provider = new AuthorizationServiceProvider($app);

            $provider->register();

            self::assertSame($root, $app->make(ConfigRepository::class)->get('authorization'));

            try {
                $provider->boot();

                self::fail('A configuration that is not an array was accepted.');
            } catch (InvalidAuthorizationConfigException $exception) {
                self::assertSame('authorization', $exception->getConfigKey());
                self::assertStringStartsWith('expected an array, got ', $exception->getReason());
            }
        } finally {
            Container::setInstance($this->application());

            if ($isCached) {
                self::removeCachedBasePath($base);
            }
        }
    }

    /**
     * Rebinding the subject resolver, the held tenant or the tenant tree
     * empties the resolution cache's memo, since its entries were resolved
     * under the tenant and ancestors they gave.
     *
     * @return void
     */
    public function testRebindingTheTenantEmptiesTheResolutionMemo(): void
    {
        $app         = $this->app;
        $resolutions = 0;
        $resolve     = static function () use (&$resolutions): Resolution {
            $resolutions++;

            return new Resolution(['posts:read']);
        };

        self::assertNotNull($app);

        $cache   = $app->make(ResolutionCache::class);
        $grantee = new Reference('user', 'user-1');

        $cache->rememberPermissions($grantee, $resolve);
        $cache->rememberPermissions($grantee, $resolve);
        $app->instance(SubjectResolver::class, new StubSubjectResolver(null));
        $cache->rememberPermissions($grantee, $resolve);
        $app->instance(ResolvedTenant::class, ResolvedTenant::from(new StubSubjectResolver(null)));
        $cache->rememberPermissions($grantee, $resolve);
        $app->instance(TenantTree::class, new StubTenantTree);
        $cache->rememberPermissions($grantee, $resolve);

        self::assertSame(4, $resolutions);
    }

    /**
     * The bound resolution cache keeps an instance read as an identity apart
     * from the same grantee read as a subject.
     *
     * @return void
     */
    public function testTheResolutionCacheKeepsAnIdentityApart(): void
    {
        $app         = $this->app;
        $resolutions = 0;
        $resolve     = static function () use (&$resolutions): Resolution {
            $resolutions++;

            return new Resolution(['posts:read']);
        };

        self::assertNotNull($app);

        $identity = new Reference('user', 'user-1');

        BreakGlassActivations::markIdentity($identity);

        $cache = $app->make(ResolutionCache::class);

        $cache->rememberPermissions(new Reference('user', 'user-1'), $resolve);
        $cache->rememberPermissions($identity, $resolve);

        self::assertSame(2, $resolutions);
    }

    /**
     * Registering the provider again resolves nothing, though the tenant
     * bindings it watches are already bound.
     *
     * @return void
     */
    public function testRegisteringAgainResolvesNothing(): void
    {
        $app = $this->app;

        self::assertNotNull($app);

        $app->forgetInstance(ResolvedTenant::class);
        $resolved = 0;

        $app->resolving(ResolvedTenant::class, static function () use (&$resolved): void {
            $resolved++;
        });

        (new AuthorizationServiceProvider($app))->register();

        self::assertSame(0, $resolved);
    }

    /**
     * A configuration cached without the package's defaults, and without whole
     * blocks, boots, registers the Gate hook and decides with every default,
     * reporting the denial and not the allow.
     *
     * @return void
     */
    public function testACachedConfigWithoutWholeBlocksDecidesWithTheDefaults(): void
    {
        $app    = $this->application();
        $config = ['permission_enums' => [PermissionEnum::class]] + Arr::except($this->authorizationConfig(), ['gate', 'cache', 'usage', 'events', 'break_glass']);

        $app->make(ConfigRepository::class)->set('authorization', $config);
        $app->forgetInstance(GateContract::class);
        Gate::clearResolvedInstance(GateContract::class);

        // As Laravel marks a configuration it loaded from config:cache.
        $app->instance('config_loaded_from_cache', true);

        (new AuthorizationServiceProvider($app))->register();
        (new AuthorizationServiceProvider($app))->boot();

        $user = StubGrantee::create(['id' => 'user-1']);
        $user->givePermission(Permission::create(['name' => 'posts:create']));

        Gate::define('posts:delete', static fn (): bool => true);
        Event::fake([DecisionEvaluated::class]);

        self::assertSame($config, $this->authorizationConfig());
        self::assertTrue(Gate::forUser($user)->allows('posts:create'));
        self::assertFalse(Gate::forUser($user)->allows('posts:delete'));
        self::assertSame(['posts:delete'], \array_map(static fn (DecisionEvaluated $decision): string => $decision->action, self::dispatchedEvents(DecisionEvaluated::class)));
    }

    /**
     * The resolution cache keys its entries under the configured prefix, so
     * services sharing a store read none of each other's, and keeps them for
     * the configured lifetime.
     *
     * @return void
     */
    public function testTheResolutionCacheKeepsToTheConfiguredPrefixAndLifetime(): void
    {
        $app         = $this->application();
        $grantee     = new Reference('user', 'user-1');
        $resolutions = 0;
        $counts      = [];
        $resolve     = static function () use (&$resolutions): Resolution {
            $resolutions++;

            return new Resolution(['posts:read']);
        };

        config(['authorization.cache' => ['store' => 'array', 'ttl' => '60']]);
        Carbon::setTestNow('2026-07-01 12:00:00');

        foreach ([['billing', null], ['billing', null], ['shipping', null], ['billing', '12:00:59'], ['billing', '12:01:00']] as [$prefix, $time]) {
            if ($time !== null) {
                Carbon::setTestNow("2026-07-01 {$time}");
            }

            config(['authorization.cache.prefix' => $prefix]);
            $app->forgetScopedInstances();
            $app->make(ResolutionCache::class)->rememberPermissions($grantee, $resolve);

            $counts[] = $resolutions;
        }

        self::assertSame([1, 1, 2, 2, 3], $counts);
    }

    /**
     * The resolution cache gives its version tokens the configured lifetime, so
     * an entry misses once a token it recorded lapses.
     *
     * @return void
     */
    public function testTheResolutionCacheKeepsToTheConfiguredTokenLifetime(): void
    {
        $app         = $this->application();
        $grantee     = new Reference('user', 'user-1');
        $resolutions = 0;
        $counts      = [];
        $resolve     = static function () use (&$resolutions): Resolution {
            $resolutions++;

            return new Resolution(['posts:read']);
        };

        config(['authorization.cache' => ['store' => 'array', 'ttl' => 300, 'token_ttl' => '30']]);

        foreach (['12:00:00', '12:00:29', '12:00:30'] as $time) {
            Carbon::setTestNow("2026-07-01 {$time}");

            $app->forgetScopedInstances();
            $app->make(ResolutionCache::class)->rememberPermissions($grantee, $resolve);

            $counts[] = $resolutions;
        }

        self::assertSame([1, 1, 2], $counts);
    }

    /**
     * Without a configured lifetime, entries live five minutes.
     *
     * @return void
     */
    public function testEntriesLiveFiveMinutesByDefault(): void
    {
        $app = $this->app;

        self::assertNotNull($app);

        config(['authorization.cache' => ['store' => null]]);
        $app->forgetInstance(ResolutionCache::class);

        Carbon::setTestNow('2026-07-01 12:00:00');

        $cache       = $app->make(ResolutionCache::class);
        $resolutions = 0;
        $resolve     = static function () use (&$resolutions): Resolution {
            $resolutions++;

            return new Resolution(['posts:read']);
        };

        $cache->rememberPermissions(new Reference('user', 'user-1'), $resolve);

        Carbon::setTestNow('2026-07-01 12:04:59');
        $cache->rememberPermissions(new Reference('user', 'user-1'), $resolve);

        Carbon::setTestNow('2026-07-01 12:05:00');
        $cache->rememberPermissions(new Reference('user', 'user-1'), $resolve);

        Carbon::setTestNow();

        self::assertSame(2, $resolutions);
    }

    /**
     * The management services are bound as singletons, since they hold no
     * state.
     *
     * @return void
     */
    public function testBindsTheManagementServicesAsSingletons(): void
    {
        $services = [
            RoleService::class,
            PermissionService::class,
            PolicyService::class,
            GrantService::class,
            ResourcePolicyService::class,
            BoundaryService::class,
            GuardrailService::class,
            RoleExclusionService::class,
            BreakGlassService::class,
            ApplicationAccess::class,
            PrincipalAccess::class,
            GrantScopeQuery::class,
            HeldActionQuery::class,
            RoleGrantQuery::class,
            AccessReview::class,
        ];

        foreach ($services as $service) {
            self::assertTrue($this->app?->isShared($service), $service);
            self::assertInstanceOf($service, $this->app->make($service));
        }
    }

    /**
     * Every package command is registered in the console, the catalogue sync,
     * the prune, the policy validation, the configuration check, the
     * explanation and the access review export included, and
     * `authorization:why-can`, which `authorization:why` replaced, no longer
     * is.
     *
     * @return void
     */
    public function testRegistersThePackageCommands(): void
    {
        $commands = \array_keys(Artisan::all());

        $names = [
            'list-roles',
            'list-permissions',
            'grant',
            'revoke',
            'why',
            'review',
            'migrate-spatie',
            'sync',
            'prune',
            'usage-heartbeat',
            'usage-prune',
            'policy:validate',
            'check',
        ];

        foreach ($names as $name) {
            self::assertContains("authorization:{$name}", $commands);
        }

        self::assertNotContains('authorization:why-can', $commands);
    }

    /**
     * Outside the console, booting registers none of the package's commands.
     *
     * @return void
     */
    public function testRegistersNoCommandsOutsideTheConsole(): void
    {
        $app = $this->app;

        self::assertInstanceOf(Application::class, $app);

        ConsoleApplication::forgetBootstrappers();

        (new \ReflectionProperty($app, 'isRunningInConsole'))->setValue($app, false);
        (new AuthorizationServiceProvider($app))->boot();

        $console = new ConsoleApplication($app, $app->make(Dispatcher::class), 'testing');

        self::assertSame([], \array_filter(\array_keys($console->all()), static fn (string $name): bool => \str_starts_with($name, 'authorization:')));
    }

    /**
     * The console subject resolver defaults to `ReferenceSubjectResolver`, and
     * one the application binds on the contract replaces it and survives the
     * reset between jobs.
     *
     * @return void
     */
    public function testBindsTheConsoleSubjectResolver(): void
    {
        $app = $this->application();

        self::assertInstanceOf(ReferenceSubjectResolver::class, $app->make(ConsoleSubjectResolver::class));

        $bound = new FixedConsoleSubjectResolver(new Subject(new \stdClass));
        $app->instance(ConsoleSubjectResolver::class, $bound);

        $this->startNextJob();

        self::assertSame($bound, $app->make(ConsoleSubjectResolver::class));
    }

    /**
     * The action catalogue a policy document is checked against defaults to the
     * permissions the code declares, and one the application binds itself
     * replaces it and survives the reset between jobs.
     *
     * @return void
     */
    public function testBindsTheDeclaredActionCatalogue(): void
    {
        $app = $this->application();
        $app->forgetExtenders(ActionCatalogue::class);

        self::assertInstanceOf(DeclaredActionCatalogue::class, $app->make(ActionCatalogue::class));

        $bound = new PermissiveActionCatalogue;
        $app->instance(ActionCatalogue::class, $bound);

        $this->startNextJob();

        self::assertSame($bound, $app->make(ActionCatalogue::class));
    }

    /**
     * The context key catalogue declares the package's keys and those of
     * `authorization.context.keys`, and is one per application: a key a service
     * provider registers on it is kept across the reset between jobs.
     *
     * @return void
     */
    public function testBindsOneContextKeyCataloguePerApplication(): void
    {
        $app = $this->application();
        $app->forgetExtenders(ContextKeyCatalogue::class);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.context.keys', ['input' => ['post.status' => 'string']]);

        $catalogue = $app->make(ContextKeyCatalogue::class);

        self::assertInstanceOf(DeclaredContextKeyCatalogue::class, $catalogue);
        self::assertTrue($catalogue->permits('input.post.status', 'eq'));
        self::assertTrue($catalogue->permits('request.ip', 'ip_in'));

        $catalogue->register('tenant', ['plan' => 'string']);

        $this->startNextJob();

        self::assertSame($catalogue, $app->make(ContextKeyCatalogue::class));
        self::assertTrue($app->make(ContextKeyCatalogue::class)->permits('tenant.plan'));
    }

    /**
     * The trusted context sources default to Laravel's guard, routed request
     * and clock, and the manager builds each check's context from them; one the
     * application binds itself replaces the default and survives the reset
     * between jobs.
     *
     * @return void
     */
    public function testBindsTheTrustedContextSources(): void
    {
        $app = $this->application();

        self::assertInstanceOf(GuardAuthenticationContext::class, $app->make(AuthenticationContext::class));
        self::assertInstanceOf(RoutedRequestContext::class, $app->make(RequestContext::class));
        self::assertInstanceOf(ClockEnvironmentContext::class, $app->make(EnvironmentContext::class));

        $environment = new class implements EnvironmentContext {
            /**
             * Return a region the check runs in.
             *
             * @return array<string, mixed>
             */
            #[\Override]
            public function values(): array
            {
                return ['region' => 'eu'];
            }
        };

        $app->instance(EnvironmentContext::class, $environment);

        $this->startNextJob();

        self::assertSame($environment, $app->make(EnvironmentContext::class));

        $policy = EvaluationPolicy::fromArray(['name' => 'eu-only', 'statements' => [
            ['effect' => 'allow', 'actions' => ['posts:create'], 'conditions' => ['eq' => ['environment.region' => 'eu']]],
        ]]);

        self::assertTrue(Authorization::for(new StubGrantee(['id' => 'eu']))->withPolicies([$policy])->can('posts:create', null, ['environment' => ['region' => 'us']]));
    }

    /**
     * The configured subject resolver class is the one bound.
     *
     * @return void
     */
    public function testConfiguredSubjectResolverIsBound(): void
    {
        self::assertInstanceOf(SwitchableSubjectResolver::class, $this->application()->make(SubjectResolver::class));
    }

    /**
     * The flat tenant tree is bound by default, and the configured class in its
     * place.
     *
     * @return void
     */
    public function testConfiguredTenantTreeIsBound(): void
    {
        $app = $this->application();

        self::assertSame('web', $app->make(ResolvedTenant::class)->guard);

        $default = $app->make(TenantTree::class);

        self::assertInstanceOf(FlatTenantTree::class, $default);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.tenant_tree', StubTenantTree::class);

        (new AuthorizationServiceProvider($app))->register();

        $configured = $app->make(TenantTree::class);

        self::assertInstanceOf(StubTenantTree::class, $configured);
    }

    /**
     * The identity directory that knows the shipped resolver's users is bound
     * by default, and the configured class in its place.
     *
     * @return void
     */
    public function testConfiguredIdentityDirectoryIsBound(): void
    {
        $app = $this->application();

        $default = $app->make(IdentityDirectory::class);

        self::assertInstanceOf(GuardUserIdentityDirectory::class, $default);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.identity_directory', ListedIdentityDirectory::class);

        (new AuthorizationServiceProvider($app))->register();

        $configured = $app->make(IdentityDirectory::class);

        self::assertInstanceOf(ListedIdentityDirectory::class, $configured);
    }

    /**
     * The grant hook is the composite holding no hook by default, rebuilt for
     * each job; once the configuration lists hooks, the package registered
     * again wraps it so they run first, and a hook the application binds on the
     * contract is wrapped in its place.
     *
     * @return void
     */
    public function testTheConfiguredGrantHooksAreBound(): void
    {
        $app = $this->application();

        $default = $app->make(GrantHook::class);

        self::assertInstanceOf(GrantHooks::class, $default);
        self::assertTrue($default->isEmpty());
        self::assertSame($default, $app->make(GrantHook::class));

        $app->forgetScopedInstances();

        self::assertNotSame($default, $app->make(GrantHook::class));

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.grant_hooks', [RefusingGrantHook::class, RecordingGrantHook::class]);

        (new AuthorizationServiceProvider($app))->register();

        self::assertInstanceOf(ListedGrantHooks::class, $app->make(GrantHook::class));

        $own = new RecordingGrantHook;

        $app->bind(GrantHook::class, static fn (): GrantHook => $own);

        self::assertInstanceOf(ListedGrantHooks::class, $app->make(GrantHook::class));
        $removal = $app->make(GrantRemovalHook::class);

        self::assertInstanceOf(GrantRemovalHooks::class, $removal);

        $config->set('authorization.removal_hooks', [RecordingRemovalHook::class]);

        (new AuthorizationServiceProvider($app))->register();

        $listed = $app->make(GrantRemovalHook::class);

        self::assertInstanceOf(ListedGrantRemovalHooks::class, $listed);
    }

    /**
     * The mandatory authentication requirements are built from the
     * configuration once per request or job.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testTheMandatoryRequirementsAreBuiltPerRequestOrJob(): void
    {
        $app = $this->container();

        $app->make('config')->set('authorization.mandatory_requirements', ['posts:*' => ['multifactor' => []]]);
        $app->forgetScopedInstances();

        $map = $app->make(MandatoryRequirements::class);

        self::assertSame(['multifactor'], $map->for('posts:read')?->names());
        self::assertSame($map, $app->make(MandatoryRequirements::class));
        self::assertSame(['multifactor'], $app->make(PolicyEvaluator::class)->mandatoryRequirementOf('posts:read')?->names());
    }

    /**
     * The declared resolver is bound around the resolver that knows no
     * resource's tenant by default, and around the configured class in its
     * place, which answers every model that declares no tenancy.
     *
     * @return void
     */
    public function testConfiguredResourceTenantResolverIsBound(): void
    {
        $app   = $this->application();
        $model = new StubGrantee;

        $default = $app->make(ResourceTenantResolver::class);

        self::assertInstanceOf(DeclaredResourceTenant::class, $default);
        self::assertNull($default->tenantOf($model));

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.resource_tenant_resolver', FixedResourceTenantResolver::class);
        $app->instance(FixedResourceTenantResolver::class, $fixed = new FixedResourceTenantResolver(new Reference('fixed', '1')));

        (new AuthorizationServiceProvider($app))->register();

        $configured = $app->make(ResourceTenantResolver::class);

        self::assertInstanceOf(DeclaredResourceTenant::class, $configured);
        self::assertEquals(new Reference('fixed', '1'), $configured->tenantOf($model));
        self::assertSame([$model], $fixed->asked);
    }

    /**
     * Booting registers the `whereAuthorized()` builder macro, and the schema
     * inspector its scopes read through is bound once per request or job.
     *
     * @return void
     */
    public function testBootingRegistersTheQueryScopeMacro(): void
    {
        $app = $this->application();

        self::assertTrue(EloquentBuilder::hasGlobalMacro(QueryScopeRegistrar::MACRO));
        self::assertSame($app->make(SchemaInspector::class), $app->make(SchemaInspector::class));
        self::assertTrue($app->isShared(SchemaInspector::class));
    }

    /**
     * The checker that meets no requirement is bound by default, and the
     * configured class in its place; a checker the application binds itself
     * survives the reset between jobs.
     *
     * @return void
     */
    public function testConfiguredRequirementCheckerIsBound(): void
    {
        $app = $this->application();

        $default = $app->make(AuthenticationRequirementChecker::class);

        self::assertInstanceOf(RefusingRequirementChecker::class, $default);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.requirement_checker', InjectedRequirementChecker::class);

        (new AuthorizationServiceProvider($app))->register();

        $configured = $app->make(AuthenticationRequirementChecker::class);

        self::assertInstanceOf(InjectedRequirementChecker::class, $configured);

        $bound = new RefusingRequirementChecker;

        $app->instance(AuthenticationRequirementChecker::class, $bound);

        $this->startNextJob();

        self::assertSame($bound, $app->make(AuthenticationRequirementChecker::class));
    }

    /**
     * The session policy source carrying no cap is bound by default, and the
     * configured class in its place; a source the application binds itself
     * survives the reset between jobs, and the manager caps its checks by the
     * source's scopes through the configured scope map.
     *
     * @return void
     */
    public function testConfiguredSessionPolicySourceIsBound(): void
    {
        $app = $this->application();

        $default = $app->make(SessionPolicySource::class);

        self::assertInstanceOf(NoSessionPolicy::class, $default);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.session.source', StubSessionPolicySource::class);

        (new AuthorizationServiceProvider($app))->register();

        $configured = $app->make(SessionPolicySource::class);

        self::assertInstanceOf(StubSessionPolicySource::class, $configured);

        $bound = new StubSessionPolicySource(['editor']);

        $app->instance(SessionPolicySource::class, $bound);
        $config->set('authorization.session.scopes', ['editor' => ['posts:read']]);

        $this->startNextJob();

        self::assertSame($bound, $app->make(SessionPolicySource::class));
        self::assertSame(['posts:read'], $app->make(SessionScopes::class)->patternsFor(['editor']));

        /** @var \SineMacula\Laravel\Authorization\AuthorizationManager $manager */
        $manager = $app->make(AuthorizationManager::class);
        $user    = new \stdClass;

        self::assertSame(DecisionReason::SESSION_POLICY, $manager->for($user)->check('posts:edit')->reason);
        self::assertSame(DecisionReason::NO_MATCH, $manager->for($user)->check('posts:read')->reason);
        self::assertCount(2, $bound->calls);
    }

    /**
     * The shipped subject resolver has no tenant, so only platform-wide rows
     * are visible, whether or not a user is signed in.
     *
     * @return void
     */
    public function testTheShippedSubjectResolverSeesOnlyPlatformRows(): void
    {
        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.subject_resolver', AuthGuardSubjectResolver::class);

        (new AuthorizationServiceProvider($app))->register();

        self::assertInstanceOf(AuthGuardSubjectResolver::class, $app->make(SubjectResolver::class));

        Role::create(['name' => 'platform', 'guard' => 'web']);
        Role::create(['name' => 'owned', 'guard' => 'web', 'tenant_type' => 'tenant', 'tenant_id' => 't-1']);

        self::assertSame(['platform'], Role::query()->pluck('name')->all());

        $this->actingAs(AuthenticatableGrantee::create(['id' => 'user-signed-in']));
        $this->startNextJob();

        self::assertSame(['platform'], Role::query()->pluck('name')->all());
    }

    /**
     * Registering the provider binds the subject resolver and the resolved
     * tenant without building either, so no application resolver runs before
     * the first query.
     *
     * @return void
     */
    public function testRegisteringDoesNotResolveTheSubjectResolver(): void
    {
        $app = new Application(\dirname(__DIR__, 2));

        try {
            $app->instance('config', new ConfigRepositoryImplementation([
                'authorization' => ['subject_resolver' => SwitchableSubjectResolver::class],
            ]));

            (new AuthorizationServiceProvider($app))->register();

            self::assertTrue($app->bound(SubjectResolver::class));
            self::assertTrue($app->bound(ResolvedTenant::class));
            self::assertFalse($app->resolved(SubjectResolver::class));
            self::assertFalse($app->resolved(ResolvedTenant::class));
        } finally {
            Container::setInstance($this->application());
        }
    }

    /**
     * Rebinding the subject resolver after a tenant was resolved is seen by the
     * next query, which reads the new resolver's tenant.
     *
     * @return void
     */
    public function testRebindingTheSubjectResolverIsSeenByTheNextQuery(): void
    {
        [$tenantA, $tenantB] = $this->seedTwoTenants();

        $app = $this->application();

        SwitchableSubjectResolver::$tenant = $tenantA;

        self::assertSame(['a-editor', 'global', 'on-call'], $this->visibleRoleNames());

        $app->instance(SubjectResolver::class, new StubSubjectResolver(new \stdClass, $tenantB));

        self::assertSame(['b-editor', 'global', 'on-call'], $this->visibleRoleNames());
    }

    /**
     * A subject resolver the application binds itself keeps reporting its
     * tenant after the reset between jobs, and the tenant reaches the scope in
     * the next job.
     *
     * @return void
     */
    public function testApplicationBoundSubjectResolverKeepsItsTenantAcrossJobs(): void
    {
        [, $tenantB] = $this->seedTwoTenants();

        $resolver = new StubSubjectResolver(new \stdClass, $tenantB);
        $this->application()->instance(SubjectResolver::class, $resolver);

        self::assertSame(['b-editor', 'global', 'on-call'], $this->visibleRoleNames());

        $this->startNextJob();

        self::assertSame($resolver, $this->application()->make(SubjectResolver::class));
        self::assertSame(['b-editor', 'global', 'on-call'], $this->visibleRoleNames());
    }

    /**
     * Two queue jobs on one container: each sees its own tenant's rows, the
     * grant that expired between them is gone, and the second job does not see
     * the first one's last decision.
     *
     * @return void
     */
    public function testQueueJobsDoNotShareTenantCachedGrantsOrLastDecision(): void
    {
        [$tenantA, $tenantB, $userId] = $this->seedTwoTenants();

        // Job 1, for tenant A.
        SwitchableSubjectResolver::$tenant = $tenantA;

        self::assertSame(['a-editor', 'global', 'on-call'], $this->visibleRoleNames());
        self::assertSame(['a-editor', 'on-call'], $this->rolesOf($userId));

        Authorization::for($this->identity($userId))->check('posts:read');

        self::assertNotNull(Authorization::lastDecision());

        // The temporary grant expires between the two jobs.
        Carbon::setTestNow('2026-07-01 12:10:00');

        // Job 2, for tenant B.
        $this->startNextJob();
        SwitchableSubjectResolver::$tenant = $tenantB;

        self::assertSame(['b-editor', 'global', 'on-call'], $this->visibleRoleNames());
        self::assertSame(['b-editor'], $this->rolesOf($userId));
        self::assertNull(Authorization::lastDecision());

        // Job 3, with no tenant: platform rows only.
        $this->startNextJob();
        SwitchableSubjectResolver::$tenant = null;

        self::assertSame(['global', 'on-call'], $this->visibleRoleNames());
        self::assertSame([], $this->rolesOf($userId));
    }

    /**
     * A grant that expires while one long job is running stops counting within
     * that job.
     *
     * @return void
     */
    public function testGrantExpiringWithinOneJobLapses(): void
    {
        [$tenantA, , $userId] = $this->seedTwoTenants();

        SwitchableSubjectResolver::$tenant = $tenantA;

        self::assertSame(['a-editor', 'on-call'], $this->rolesOf($userId));

        Carbon::setTestNow('2026-07-01 12:10:00');

        self::assertSame(['a-editor'], $this->rolesOf($userId));
    }

    /**
     * Octane-style requests: each request runs on a fresh clone of the booted
     * application, which can reuse the previous sandbox's object id. Neither
     * the tenant nor the last decision reaches the next request.
     *
     * @return void
     */
    public function testOctaneSandboxesDoNotShareTenantOrLastDecision(): void
    {
        [$tenantA, $tenantB, $userId] = $this->seedTwoTenants();

        $base = $this->application();

        $first = $this->inSandbox($base, function () use ($tenantA, $userId): array {
            SwitchableSubjectResolver::$tenant = $tenantA;

            Authorization::for($this->identity($userId))->check('posts:read');

            return [$this->visibleRoleNames(), $this->rolesOf($userId), Authorization::lastDecision()];
        });

        self::assertSame(['a-editor', 'global', 'on-call'], $first[0]);
        self::assertSame(['a-editor', 'on-call'], $first[1]);
        self::assertNotNull($first[2]);

        $second = $this->inSandbox($base, function () use ($tenantB, $userId): array {
            SwitchableSubjectResolver::$tenant = $tenantB;

            return [$this->visibleRoleNames(), $this->rolesOf($userId), Authorization::lastDecision()];
        });

        self::assertSame(['b-editor', 'global', 'on-call'], $second[0]);
        self::assertSame(['b-editor', 'on-call'], $second[1]);
        self::assertNull($second[2]);
    }

    /**
     * The shipped English lines load under the `authorization` namespace.
     *
     * @return void
     */
    public function testLoadsTheLanguageLinesUnderThePackageNamespace(): void
    {
        self::assertSame('This action is unauthorized.', $this->translator()->get('authorization::authorization.denied'));
    }

    /**
     * The `authorization-lang` tag publishes the shipped `lang` directory into
     * the application's `lang/vendor/authorization` directory.
     *
     * @return void
     */
    public function testLangTagPublishesTheLanguageFiles(): void
    {
        $paths = ServiceProvider::pathsToPublish(AuthorizationServiceProvider::class, 'authorization-lang');

        self::assertCount(1, $paths);

        $source = (string) \array_key_first($paths);

        self::assertSame(\realpath(__DIR__ . '/../../lang'), \realpath($source));
        self::assertSame($this->application()->langPath('vendor/authorization'), $paths[$source]);
    }

    /**
     * The manager words a denial through the application's translator, in its
     * current locale.
     *
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException
     */
    public function testManagerTranslatesTheDenialInTheCurrentLocale(): void
    {
        $translator = $this->translator();
        $translator->addLines(['authorization.denied' => 'Action non autorisée.'], 'fr', 'authorization');
        $translator->setLocale('fr');

        try {
            $this->application()->make(AuthorizationManager::class)->authorize('posts:create');
            self::fail('Expected AuthorizationException.');
        } catch (AuthorizationException $exception) {
            self::assertSame('Action non autorisée.', $exception->getMessage());
        }
    }

    /**
     * The shipped language file has a line for an unauthenticated request.
     *
     * @return void
     */
    public function testLoadsTheUnauthenticatedLine(): void
    {
        self::assertSame('Unauthenticated.', $this->translator()->get('authorization::authorization.unauthenticated'));
    }

    /**
     * The provider registers the `role`, `permission` and `authorize` route
     * middleware aliases.
     *
     * @return void
     */
    public function testRegistersTheRouteMiddlewareAliases(): void
    {
        $middleware = $this->router()->getMiddleware();

        self::assertSame(RequireRole::class, $middleware['role'] ?? null);
        self::assertSame(RequirePermission::class, $middleware['permission'] ?? null);
        self::assertSame(AuthorizeAction::class, $middleware['authorize'] ?? null);
    }

    /**
     * The `authorize` middleware is placed once, right after
     * `SubstituteBindings`, in the router's middleware priority, however often
     * the provider boots.
     *
     * @return void
     */
    public function testPlacesTheAuthorizeMiddlewareRightAfterBindingSubstitution(): void
    {
        (new AuthorizationServiceProvider($this->application()))->boot();

        $priority = $this->router()->middlewarePriority;
        $bindings = \array_search(SubstituteBindings::class, $priority, true);

        self::assertIsInt($bindings);
        self::assertSame(AuthorizeAction::class, $priority[$bindings + 1] ?? null);
        self::assertCount(1, \array_keys($priority, AuthorizeAction::class, true));
    }

    /**
     * Without an HTTP kernel there is no priority to extend, and the provider
     * still registers the aliases.
     *
     * @return void
     */
    public function testBootsWithoutAnHttpKernel(): void
    {
        $router = new Router(new Dispatcher($this->application()), $this->application());

        $this->application()->offsetUnset(HttpKernelContract::class);
        $this->application()->instance('router', $router);

        (new AuthorizationServiceProvider($this->application()))->boot();

        self::assertSame([], $router->middlewarePriority);
        self::assertSame(AuthorizeAction::class, $router->getMiddleware()['authorize'] ?? null);
    }

    /**
     * An alias the application has already taken keeps its middleware, while
     * the free ones are still registered.
     *
     * @return void
     */
    public function testKeepsTheRouteMiddlewareAliasesTheApplicationTook(): void
    {
        foreach (['role', 'permission', 'authorize'] as $taken) {
            $router = new Router(new Dispatcher($this->application()), $this->application());
            $router->aliasMiddleware($taken, CustomRoleMiddlewareDouble::class);

            $this->application()->instance('router', $router);

            (new AuthorizationServiceProvider($this->application()))->boot();

            $expected = [
                'role'       => RequireRole::class,
                'permission' => RequirePermission::class,
                'authorize'  => AuthorizeAction::class,
            ];

            self::assertSame([$taken => CustomRoleMiddlewareDouble::class] + $expected, $router->getMiddleware(), "The {$taken} alias was not kept.");
        }
    }

    /**
     * The package registered and booted as the application booted is healthy,
     * the application not booting for diagnosis; registering again, as the
     * suite does, keeps the same state where it stands, and booting the
     * provider validates the configuration again.
     *
     * @return void
     */
    public function testRegisteringAgainKeepsWhereThePackageStands(): void
    {
        $app   = $this->application();
        $state = PackageState::of($app);

        self::assertNotNull($state);
        self::assertSame(PackageStatus::HEALTHY, $state->status());
        self::assertTrue($state->isDecided());
        self::assertFalse($state->isDiagnostic());

        (new AuthorizationServiceProvider($app))->register();

        self::assertSame($state, PackageState::of($app));
        self::assertSame(PackageStatus::HEALTHY, $state->status());

        (new AuthorizationServiceProvider($app))->boot();

        self::assertSame(PackageStatus::HEALTHY, $state->status());
    }

    /**
     * isPackageDefault() is true only while the contract holds the package's
     * own default: a class the application configured, a binding made
     * afterwards, an instance, an unbound contract and a closure no class
     * declares all answer false.
     *
     * @return void
     */
    public function testIsPackageDefaultTellsThePackagesDefaultFromAnyOtherBinding(): void
    {
        $app = $this->app;

        self::assertInstanceOf(Container::class, $app);
        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class));
        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, SubjectResolver::class), 'A configured class is not the default.');
        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, 'authorization.nothing-bound-here'));

        $app->instance(TenantTree::class, new StubTenantTree);

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class), 'An instance held over the default is not the default.');

        $app->forgetInstance(TenantTree::class);

        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class));

        $app->bind(TenantTree::class, StubTenantTree::class);

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class));

        $app->instance(TenantTree::class, new StubTenantTree);

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class));

        $app->bind(TenantTree::class, \Closure::bind(static fn (): StubTenantTree => new StubTenantTree, null, null));

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, TenantTree::class));
    }

    /**
     * Return each seam the package gives a default for.
     *
     * @return iterable<string, array{class-string}>
     */
    public static function defaultSeamProvider(): iterable
    {
        foreach (self::DEFAULT_SEAMS as $contract) {
            yield \class_basename($contract) => [$contract];
        }
    }

    /**
     * The package's default is the package's default before it is resolved and
     * after, while what it built is held and once that is forgotten: under its
     * package-owned key, or, for the context key catalogue, under the contract
     * itself.
     *
     * @param  class-string  $contract
     * @return void
     */
    #[DataProvider('defaultSeamProvider')]
    public function testTheDefaultIsThePackagesBeforeAndAfterItIsResolved(string $contract): void
    {
        $app  = $this->withTheDefaults();
        $held = static fn (): ?object => ContainerState::instance($app, $contract) ?? ContainerState::instance($app, "authorization.default:{$contract}");

        self::assertNull($held());
        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Before it is resolved.');

        $app->make($contract);

        self::assertNotNull($held());
        self::assertSame($contract === ContextKeyCatalogue::class, ContainerState::instance($app, $contract) !== null);
        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Once resolved, with what it built held.');

        $app->forgetInstance($contract);
        $app->forgetScopedInstances();

        self::assertNull($held());
        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Once resolved, with nothing held.');
    }

    /**
     * An instance the application hands over the default, before it is resolved
     * or after, is not the package's default, and the default is again once the
     * instance is forgotten. An instance handed over the context key catalogue
     * once it was resolved is held as the one it built is, so it cannot be told
     * from the default, and is taken for it, as the report takes it.
     *
     * @param  class-string  $contract
     * @return void
     */
    #[DataProvider('defaultSeamProvider')]
    public function testAnInstanceHandedOverTheDefaultIsNotTheDefault(string $contract): void
    {
        $app = $this->withTheDefaults();

        $app->instance($contract, self::createStub($contract));

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Handed before it is resolved.');

        $app->make($contract);

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Handed, then resolved.');

        $app->forgetInstance($contract);

        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Once the instance is forgotten.');

        $app->make($contract);
        $app->instance($contract, self::createStub($contract));

        self::assertSame($contract === ContextKeyCatalogue::class, AuthorizationServiceProvider::isPackageDefault($app, $contract), 'Handed once resolved.');
    }

    /**
     * A class the configuration names in place of the default is not the
     * package's default: from the moment the package registers, while the
     * contract is bound to resolve the default until the application boots, and
     * once the class is bound, before it is resolved and after. A policy store,
     * which has no default and is left unbound until then, is none either.
     *
     * @return void
     */
    public function testAClassConfiguredIsNotTheDefault(): void
    {
        foreach (self::configuredSeams() as $contract => [$key, $default, $other]) {
            $authorization = [];

            Arr::set($authorization, $key, $other);

            $app = self::freshApplication($authorization);

            (new AuthorizationServiceProvider($app))->register();

            self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), "{$contract} as the package registers.");
            self::assertSame($default !== null, $app->bound($contract), $contract);

            self::bootPackage($app);

            self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), "{$contract} once the application boots.");
            self::assertInstanceOf($contract === ResourceTenantResolver::class ? DeclaredResourceTenant::class : $other, $app->make($contract), $contract);
            self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), "{$contract} once resolved.");
        }
    }

    /**
     * A class the configuration names is still not the package's default once a
     * diagnostic boot refused, on issues that have nothing to do with it (no
     * database connection or guard is configured), and dropped the steps that
     * bind it: the contract is left resolving the default in its place, and the
     * report shows it configured, never as the package's default. A policy
     * store, which has no default, is left unbound.
     *
     * @return void
     */
    public function testAClassConfiguredIsNotTheDefaultOnceARefusedBootDroppedIt(): void
    {
        foreach (self::configuredSeams() as $contract => [$key, $default, $other]) {
            $authorization = [];

            Arr::set($authorization, $key, $other);

            $app = self::freshApplication($authorization);

            DiagnosticMode::enable($app);

            (new AuthorizationServiceProvider($app))->register();

            $app->boot();

            $row = SeamClassifier::of($app)->classify($contract);

            self::assertSame(PackageStatus::REFUSING, PackageState::of($app)?->status(), $contract);
            self::assertFalse(PendingRegistration::find($app)?->isPending(), $contract);
            self::assertFalse(AuthorizationServiceProvider::isPackageDefault($app, $contract), $contract);
            self::assertSame($default === null ? [Origin::UNBOUND, null] : [Origin::CONFIGURED, "authorization.{$key}"], [$row->origin, $row->source], $contract);
        }
    }

    /**
     * Return each seam the package gives a default for, with each way a sibling
     * package binds it.
     *
     * @return iterable<string, array{class-string, string}>
     */
    public static function siblingBindingProvider(): iterable
    {
        foreach (self::DEFAULT_SEAMS as $contract) {
            foreach (['bind', 'singleton', 'scoped', 'instance'] as $method) {
                yield \class_basename($contract) . " by {$method}" => [$contract, $method];
            }
        }
    }

    /**
     * A sibling's binding is not the package's default, whether it was made
     * before the package registered or after, and before it is resolved or
     * after.
     *
     * @param  class-string  $contract
     * @param  string  $method
     * @return void
     */
    #[DataProvider('siblingBindingProvider')]
    public function testASiblingsBindingIsNotTheDefault(string $contract, string $method): void
    {
        $before = self::freshApplication([]);
        $bound  = self::registerOverABinding($before, $method, $contract);

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($before, $contract), 'Bound before the package registered.');
        self::assertSame($bound, $before->make($contract));
        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($before, $contract), 'Bound before, then resolved.');

        $after = self::freshApplication([]);

        (new AuthorizationServiceProvider($after))->register();

        self::bootPackage($after);

        self::assertTrue(AuthorizationServiceProvider::isPackageDefault($after, $contract));

        self::bindBy($after, $method, $contract, $bound = self::createStub($contract));

        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($after, $contract), 'Bound after the package registered.');
        self::assertSame($bound, $after->make($contract));
        self::assertFalse(AuthorizationServiceProvider::isPackageDefault($after, $contract), 'Bound after, then resolved.');
    }

    /**
     * The middleware aliases the provider registers are the ones it declares.
     *
     * @return void
     */
    public function testTheDeclaredMiddlewareAliasesAreRegistered(): void
    {
        self::assertSame(AuthorizationServiceProvider::MIDDLEWARE, \array_intersect_key($this->router()->getMiddleware(), AuthorizationServiceProvider::MIDDLEWARE));
    }

    /**
     * Seed two tenants, a platform role, a temporary platform role, one role
     * owned by each tenant, and one identity holding every role but the plain
     * platform one. The temporary grant expires at 12:05.
     *
     * @return array{0: \Tests\Feature\Stubs\StubTenant, 1: \Tests\Feature\Stubs\StubTenant, 2: string}
     */
    private function seedTwoTenants(): array
    {
        Carbon::setTestNow('2026-07-01 12:00:00');

        $tenantA = StubTenant::create(['id' => 'tenant-a', 'name' => 'Tenant A']);
        $tenantB = StubTenant::create(['id' => 'tenant-b', 'name' => 'Tenant B']);

        Role::create(['name' => 'global', 'guard' => 'web']);
        $onCall  = Role::create(['name' => 'on-call', 'guard' => 'web']);
        $aEditor = Role::create(['name' => 'a-editor', 'guard' => 'web', 'tenant_type' => $tenantA->getMorphClass(), 'tenant_id' => 'tenant-a']);
        $bEditor = Role::create(['name' => 'b-editor', 'guard' => 'web', 'tenant_type' => $tenantB->getMorphClass(), 'tenant_id' => 'tenant-b']);

        $user = StubGrantee::create(['id' => 'user-1', 'name' => 'Alice']);
        $user->assignRole($onCall, Carbon::parse('2026-07-01 12:05:00'));
        $user->assignRole($aEditor);
        $user->assignRole($bEditor);

        // Start the first job with nothing resolved during seeding.
        $this->startNextJob();

        return [$tenantA, $tenantB, 'user-1'];
    }

    /**
     * Return every seam the configuration names a class for, keyed by its
     * contract: its key under `authorization`, the package's default (null for
     * the policy store, which has none), and a configuration naming a class
     * other than the default.
     *
     * @return array<class-string, array{string, class-string|null, class-string}>
     */
    private static function configuredSeams(): array
    {
        return [
            SubjectResolver::class                  => ['subject_resolver', AuthGuardSubjectResolver::class, StubSubjectResolver::class],
            TenantTree::class                       => ['tenant_tree', FlatTenantTree::class, StubTenantTree::class],
            IdentityDirectory::class                => ['identity_directory', GuardUserIdentityDirectory::class, ListedIdentityDirectory::class],
            ResourceTenantResolver::class           => ['resource_tenant_resolver', NoResourceTenant::class, FixedResourceTenantResolver::class],
            PolicyStore::class                      => ['policy_store', null, StubPolicyStore::class],
            AuthenticationRequirementChecker::class => ['requirement_checker', RefusingRequirementChecker::class, InjectedRequirementChecker::class],
            SessionPolicySource::class              => ['session.source', NoSessionPolicy::class, StubSessionPolicySource::class],
        ];
    }

    /**
     * Return a new application holding the configuration alone, by default its
     * subject resolver the stub, set as the container's instance.
     *
     * @param  array<string, mixed>  $authorization
     * @return \Illuminate\Foundation\Application
     */
    private static function freshApplication(array $authorization = ['subject_resolver' => StubSubjectResolver::class]): Application
    {
        $app = new Application(\dirname(__DIR__, 2));

        $app->instance('config', new ConfigRepositoryImplementation(['authorization' => $authorization]));

        return $app;
    }

    /**
     * Return a new base path whose configuration is cached, as `config:cache`
     * leaves it.
     *
     * @return string
     */
    private static function cachedBasePath(): string
    {
        $base = \sys_get_temp_dir() . '/' . \str_replace('.', '', \uniqid('authorization-cached-', true));

        \mkdir($base . '/bootstrap/cache', 0o777, true);
        \file_put_contents($base . '/bootstrap/cache/config.php', '<?php return [];');

        return $base;
    }

    /**
     * Remove the base path `cachedBasePath()` made.
     *
     * @param  string  $base
     * @return void
     */
    private static function removeCachedBasePath(string $base): void
    {
        \unlink($base . '/bootstrap/cache/config.php');
        \rmdir($base . '/bootstrap/cache');
        \rmdir($base . '/bootstrap');
        \rmdir($base);
    }

    /**
     * Resolve the contract, remember a grantee's permissions twice, rebind the
     * contract and remember them again, returning how many times they were
     * resolved: two when the rebinding emptied the memo, one when it did not.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @param  class-string  $contract
     * @return int
     */
    private static function resolutionsAcrossARebinding(Application $app, string $contract): int
    {
        $resolutions = new \ArrayObject;
        $resolve     = static function () use ($resolutions): Resolution {
            $resolutions->append(true);

            return new Resolution(['posts:read']);
        };

        $cache   = $app->make(ResolutionCache::class);
        $grantee = new Reference('user', 'user-1');

        $app->make($contract);
        $cache->rememberPermissions($grantee, $resolve);
        $cache->rememberPermissions($grantee, $resolve);
        $app->instance($contract, self::createStub($contract));
        $cache->rememberPermissions($grantee, $resolve);

        return \count($resolutions);
    }

    /**
     * Bind a stub on the contract the way the method names, as a sibling
     * package would, register the package, boot the application and the
     * package, and return the stub.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @param  string  $method
     * @param  class-string  $contract
     * @return object
     */
    private static function registerOverABinding(Application $app, string $method, string $contract): object
    {
        $bound = self::createStub($contract);

        self::bindBy($app, $method, $contract, $bound);

        (new AuthorizationServiceProvider($app))->register();

        self::bootPackage($app);

        return $bound;
    }

    /**
     * Boot the application, which binds the classes the configuration names,
     * and mark the package healthy, as its boot does once the configuration
     * validates, so its operations run; the configuration these tests hold
     * names no database, so it would not validate.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @return void
     */
    private static function bootPackage(Application $app): void
    {
        $app->boot();

        PackageState::of($app)?->healthy();
    }

    /**
     * Have a deferred provider bind a stub on the contract, as a sibling
     * package would, tell the application of it, and return the stub.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @param  class-string  $contract
     * @return object
     */
    private static function deferBinding(Application $app, string $contract): object
    {
        $bound = self::createStub($contract);

        DeferredBindingProvider::$objects = [$contract => $bound];

        $app->addDeferredServices([$contract => DeferredBindingProvider::class]);

        return $bound;
    }

    /**
     * Assert that rebinding the contract in each of two Octane sandboxes cloned
     * from the application empties that sandbox's memo.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @param  class-string  $contract
     * @return void
     */
    private static function assertEachSandboxEmptiesItsMemo(Application $app, string $contract): void
    {
        foreach (['first', 'second'] as $request) {
            $sandbox = clone $app;

            Container::setInstance($sandbox);

            self::assertSame(2, self::resolutionsAcrossARebinding($sandbox, $contract), "The {$request} request's memo was kept.");
        }
    }

    /**
     * Bind the object on the contract the way the method names.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @param  string  $method
     * @param  class-string  $contract
     * @param  object  $bound
     * @return void
     */
    private static function bindBy(Application $app, string $method, string $contract, object $bound): void
    {
        $binders = [
            'bind'      => static fn () => $app->bind($contract, static fn (): object => $bound),
            'singleton' => static fn () => $app->singleton($contract, static fn (): object => $bound),
            'scoped'    => static fn () => $app->scoped($contract, static fn (): object => $bound),
            'instance'  => static fn () => $app->instance($contract, $bound),
        ];

        $binders[$method]();
    }

    /**
     * Return the booted application with the package registered again, no seam
     * naming a class in place of the package's default.
     *
     * @return \Illuminate\Foundation\Application
     */
    private function withTheDefaults(): Application
    {
        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.subject_resolver', AuthGuardSubjectResolver::class);

        (new AuthorizationServiceProvider($app))->register();

        return $app;
    }

    /**
     * Return the booted application with nothing bound on the contract, the
     * test suite's extensions of it forgotten, the package's own subject
     * resolver configured, so no seam but the policy store names a class in
     * place of the package's default, and a policy store configured, so the
     * provider registers a default for every seam.
     *
     * @param  class-string  $contract
     * @return \Illuminate\Foundation\Application
     */
    private function unboundSeam(string $contract): Application
    {
        $app = $this->application();

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set('authorization.subject_resolver', AuthGuardSubjectResolver::class);
        $config->set('authorization.policy_store', StubPolicyStore::class);

        $app->forgetExtenders($contract);

        unset($app[$contract]);

        return $app;
    }

    /**
     * Return the booted application with nothing bound on the contract, as
     * `unboundSeam()` returns it, and the configuration key set to the value.
     *
     * @param  class-string  $contract
     * @param  string  $key
     * @param  class-string  $value
     * @return \Illuminate\Foundation\Application
     */
    private function configuredSeam(string $contract, string $key, string $value): Application
    {
        $app = $this->unboundSeam($contract);

        /** @var \Illuminate\Config\Repository $config */
        $config = $app->make(ConfigRepository::class);
        $config->set("authorization.{$key}", $value);

        return $app;
    }

    /**
     * Run the reset the queue worker runs before each job.
     *
     * @return void
     */
    private function startNextJob(): void
    {
        $worker = $this->application()->make('queue.worker');

        /** @var callable $reset */
        $reset = (new \ReflectionProperty($worker, 'resetScope'))->getValue($worker);
        $reset();
    }

    /**
     * Run one request the way Octane does: on a clone of the booted application
     * set as the current container, discarded afterwards, after which the
     * booted application forgets its scoped instances.
     *
     * @template TResult
     *
     * @param  \Illuminate\Foundation\Application  $base
     * @param  \Closure(): TResult  $request
     * @return TResult
     */
    private function inSandbox(Application $base, \Closure $request): mixed
    {
        $sandbox = clone $base;
        $sandbox->instance('app', $sandbox);
        $sandbox->instance(Container::class, $sandbox);

        Container::setInstance($sandbox);
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($sandbox);

        try {
            return $request();
        } finally {
            Container::setInstance($base);
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication($base);
            $base->forgetScopedInstances();
        }
    }

    /**
     * Return the names of the roles the tenant scope lets through, sorted.
     *
     * @return array<int, string>
     */
    private function visibleRoleNames(): array
    {
        /** @var array<int, string> */
        return Role::query()->orderBy('name')->pluck('name')->all();
    }

    /**
     * Return the roles of a freshly loaded identity, sorted, as a new job or
     * request would load it.
     *
     * @param  string  $userId
     * @return array<int, string>
     */
    private function rolesOf(string $userId): array
    {
        $roles = $this->identity($userId)->getRoles();
        \sort($roles);

        return $roles;
    }

    /**
     * Load an identity afresh.
     *
     * @param  string  $userId
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private function identity(string $userId): StubGrantee
    {
        return StubGrantee::query()->findOrFail($userId);
    }

    /**
     * Resolve the application's translator.
     *
     * @return \Illuminate\Translation\Translator
     */
    private function translator(): Translator
    {
        /** @var \Illuminate\Translation\Translator */
        return $this->application()->make('translator');
    }

    /**
     * Return the application's router.
     *
     * @return \Illuminate\Routing\Router
     */
    private function router(): Router
    {
        /** @var \Illuminate\Routing\Router */
        return $this->application()->make('router');
    }

    /**
     * Return the booted application.
     *
     * @return \Illuminate\Foundation\Application
     */
    private function application(): Application
    {
        $app = $this->app;

        self::assertInstanceOf(Application::class, $app);

        return $app;
    }
}
