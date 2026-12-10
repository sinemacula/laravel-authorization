<?php

declare(strict_types = 1);

namespace Tests\Integration\PrincipalAccess;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Context\CheckContextFactory;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Services\PrincipalAccess;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\PermissionCatalogue;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use Tests\Integration\Administration\EscalationScenario;
use Tests\TestCase;

/**
 * The principal access parity property: over random scenarios of tenants, roles
 * with hierarchy, permissions with wildcards, policies with allows and denies,
 * boundaries, guardrails and subjects, the principals `allowedAmong()` returns
 * for each action of the catalogue, at the platform and in every tenant, are
 * exactly those `forUser()` and `check()` allow there, one at a time, with a
 * persistent store for every other scenario.
 *
 * The scenarios are drawn from `AUTHZ_PARITY_SEED`, a random seed when it is
 * not set, and there are `AUTHZ_PARITY_RUNS` of them, 10 by default; a failure
 * names the seed and the scenario, so it can be replayed. Each scenario runs in
 * a transaction of its own, rolled back after it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PrincipalAccess::class)]
final class ParityPropertyTest extends TestCase
{
    /** @var int The scenarios run when `AUTHZ_PARITY_RUNS` is not set. */
    private const int DEFAULT_RUNS = 10;

    /**
     * The principals allowed are those a check of each allows.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testThePrincipalsAllowedAreThoseCheckAllows(): void
    {
        [$seed, $runs] = self::seeding();
        $allowed       = 0;

        for ($run = 0; $run < $runs; $run++) {
            $allowed += $this->inScenario($seed + $run, $this->compared(...));
        }

        self::assertTrue($runs === 1 || $allowed > 0, "No principal was allowed anything; seed {$seed}.");
    }

    /**
     * Build the scenario and compare, for each action and scope, the principals
     * allowed with those a check of each allows, returning how many were.
     *
     * @param  \Tests\Integration\Administration\EscalationScenario  $scenario
     * @return int
     *
     * @throws \Throwable
     */
    private function compared(EscalationScenario $scenario): int
    {
        $scenario->build();

        /** @var \SineMacula\Laravel\Authorization\Support\PermissionCatalogue $catalogue */
        $catalogue  = $this->app?->make(PermissionCatalogue::class);
        $actions    = \array_unique(\array_map(static fn (PermissionDefinition $definition): string => $definition->name, $catalogue->definitions()));
        $scopes     = [AuthorizationScope::platform(), ...\array_map(AuthorizationScope::tenant(...), $scenario->tenants)];
        $principals = [];

        foreach ($scenario->subjects as $subject) {
            $principals[EscalationScenario::key($subject)] = $subject;
        }

        $count = 0;

        foreach ($scopes as $scope) {
            foreach ($actions as $action) {
                $allowed = static fn (object $principal): bool => Authorization::forUser($principal)->can($action);
                $checked = \array_keys(\array_filter($principals, static fn (object $principal): bool => $scope->within(static fn (): bool => $allowed($principal))));
                $listed  = \array_keys(\iterator_to_array(app(PrincipalAccess::class)->allowedAmong($principals, $action, $scope)));

                self::assertSame($checked, $listed, "{$action} in " . ($scope->tenant->id ?? 'the platform') . ".\n{$scenario->replay()}");

                $count += \count($listed);
            }
        }

        return $count;
    }

    /**
     * Run the scenario of the seed in a transaction of its own, rolled back
     * after it, with the state the package keeps for a request forgotten.
     *
     * @param  int  $seed
     * @param  \Closure(\Tests\Integration\Administration\EscalationScenario): int  $run
     * @return int
     *
     * @throws \PHPUnit\Framework\AssertionFailedError
     * @throws \RuntimeException
     */
    private function inScenario(int $seed, \Closure $run): int
    {
        /** @var \Illuminate\Foundation\Application $app */
        $app    = $this->app;
        $config = $app->make(ConfigRepository::class);

        $config->set('authorization.cache.store', $seed % 2 === 0 ? 'array' : null);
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

            $config->set('authorization.permission_providers', []);

            foreach ([PermissionCatalogue::class, TenantTree::class] as $abstract) {
                $app->forgetInstance($abstract);
            }

            $this->forgetState();
        }
    }

    /**
     * Forget the state the package keeps for a request or job.
     *
     * @return void
     */
    private function forgetState(): void
    {
        foreach ([ResolutionCache::class, ResolvedTenant::class, CheckContextFactory::class, 'authorization'] as $abstract) {
            $this->app?->forgetInstance($abstract);
        }
    }

    /**
     * Return the seed of the first scenario and how many to run.
     *
     * @return array{int, int}
     *
     * @throws \Random\RandomException
     */
    private static function seeding(): array
    {
        $seed = \getenv('AUTHZ_PARITY_SEED');
        $runs = \getenv('AUTHZ_PARITY_RUNS');

        return [
            \is_string($seed) && $seed !== '' ? (int) $seed : \random_int(1, 1000000),
            \is_string($runs) && $runs !== '' ? \max(1, (int) $runs) : self::DEFAULT_RUNS,
        ];
    }
}
