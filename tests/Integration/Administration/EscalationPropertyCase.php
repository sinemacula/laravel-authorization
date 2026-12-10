<?php

declare(strict_types = 1);

namespace Tests\Integration\Administration;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\AssertionFailedError;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Context\CheckContextFactory;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\PermissionCatalogue;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use Tests\TestCase;

/**
 * The random scenarios the escalation properties of delegated administration
 * are checked over, and the listings that are their oracle.
 *
 * The scenarios are drawn from `AUTHZ_PARITY_SEED`, a random seed when it is
 * not set, and there are `AUTHZ_PARITY_RUNS` of them, 150 by default; a failure
 * names the seed and the scenario, so it can be replayed. Each scenario runs in
 * a transaction of its own, rolled back after it.
 *
 * Paratest runs test files in parallel, so each property is split across shard
 * classes, each running every `SHARDS`th scenario of the sweep from its own
 * index; together they run every scenario once. A shard draws its own random
 * seed when none is set, and one no scenario falls to is skipped, so a single
 * seed replays in shard 1.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
abstract class EscalationPropertyCase extends TestCase
{
    /** @var int The shards each property is split across. */
    protected const int SHARDS = 4;

    /** @var int The shard of the class, from 1 to `SHARDS`. */
    protected const int SHARD = 1;

    /** @var int The delegated operations each scenario makes. */
    protected const int OPERATIONS = 2;

    /** @var int The scenarios run when `AUTHZ_PARITY_RUNS` is not set. */
    private const int DEFAULT_RUNS = 150;

    /**
     * Return the seeds of the scenarios this shard runs, skipping the test when
     * none falls to it.
     *
     * @return non-empty-list<int>
     *
     * @throws \Random\RandomException
     */
    protected static function seeds(): array
    {
        $seed  = \getenv('AUTHZ_PARITY_SEED');
        $runs  = \getenv('AUTHZ_PARITY_RUNS');
        $first = \is_string($seed) && $seed !== '' ? (int) $seed : \random_int(1, 1000000);
        $runs  = \is_string($runs) && $runs !== '' ? \max(1, (int) $runs) : self::DEFAULT_RUNS;
        $seeds = [];

        for ($run = static::SHARD - 1; $run < $runs; $run += self::SHARDS) {
            $seeds[] = $first + $run;
        }

        if ($seeds === []) {
            static::markTestSkipped('No scenario of the sweep falls to this shard.');
        }

        return $seeds;
    }

    /**
     * Return what each subject may take at the platform and in every tenant,
     * with no resource and on a post, by subject and scope, each listed with a
     * cold cache.
     *
     * @param  \Tests\Integration\Administration\EscalationScenario  $scenario
     * @return array<string, array<string, list<string>>>
     */
    protected function listings(EscalationScenario $scenario): array
    {
        $scopes = ['platform' => AuthorizationScope::platform()];

        foreach ($scenario->tenants as $tenant) {
            $scopes[EscalationScenario::key($tenant)] = AuthorizationScope::tenant($tenant);
        }

        foreach ($scopes as $name => $scope) {
            $scopes[$name . '@post'] = $scope->withResource(['post', 'p1']);
        }

        $listings = [];

        foreach ($scenario->subjects as $subject) {
            foreach ($scopes as $name => $scope) {
                $this->forgetState();

                $listed = Authorization::permissionsFor($subject, $scope);

                \sort($listed);

                $listings[EscalationScenario::key($subject)][$name] = $listed;
            }
        }

        return $listings;
    }

    /**
     * Run the scenario of the seed in a transaction of its own, rolled back
     * after it, with the state the package keeps for a request forgotten, and
     * entries kept in the persistent store named, an empty one, if any.
     *
     * @template TResult
     *
     * @param  int  $seed
     * @param  \Closure(\Tests\Integration\Administration\EscalationScenario): TResult  $run
     * @param  string|null  $store
     * @return TResult
     *
     * @throws \PHPUnit\Framework\AssertionFailedError
     * @throws \RuntimeException
     */
    protected function inScenario(int $seed, \Closure $run, ?string $store = null): mixed
    {
        /** @var \Illuminate\Foundation\Application $app */
        $app    = $this->app;
        $config = $app->make(ConfigRepository::class);

        $config->set('authorization.cache.store', $store);
        $app->make('cache')->store('array')->clear();
        $this->forgetState();

        DB::beginTransaction();

        $scenario = null;

        try {
            $scenario = new EscalationScenario($seed, $app);

            return $run($scenario);
        } catch (AssertionFailedError $failure) {
            throw $failure;
        } catch (\Throwable $exception) {
            throw new \RuntimeException("The scenario failed: {$exception->getMessage()}\n" . ($scenario?->replay() ?? "Seed {$seed}."), 0, $exception);
        } finally {
            DB::rollBack();
            Event::forget('*');

            $config->set('authorization.permission_providers', []);

            foreach ([PermissionCatalogue::class, TenantTree::class] as $abstract) {
                $app->forgetInstance($abstract);
            }

            $this->forgetState();
        }
    }

    /**
     * Make the call and return what refused it, or null when it committed; an
     * error or a database failure is no refusal, so it is thrown.
     *
     * @param  \Closure(): mixed  $call
     * @return \Throwable|null
     *
     * @throws \Error
     * @throws \Illuminate\Database\QueryException
     */
    protected static function refusalOf(\Closure $call): ?\Throwable
    {
        try {
            $call();
        } catch (\Error|QueryException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            return $exception;
        }

        return null;
    }

    /**
     * Forget the state the package keeps for a request or job, so the next
     * listing starts cold.
     *
     * @return void
     */
    protected function forgetState(): void
    {
        foreach ([ResolutionCache::class, ResolvedTenant::class, CheckContextFactory::class, 'authorization'] as $abstract) {
            $this->app?->forgetInstance($abstract);
        }
    }
}
