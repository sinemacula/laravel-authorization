<?php

declare(strict_types = 1);

namespace Tests\Integration\RemovalHooks;

use Carbon\CarbonImmutable;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Hooks\GrantedTarget;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\GrantTerms;
use SineMacula\Laravel\Authorization\Hooks\RemovalPhase;
use SineMacula\Laravel\Authorization\Hooks\RemovedGrant;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\RacesAnotherSession;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubTenant;
use Tests\Fixtures\RemovalHooks\KeepsAHolder;
use Tests\TestCase;

/**
 * Integration tests of two revocations racing to take the last holders of a
 * role in a tenant, against a removal hook that keeps one, on MySQL and
 * PostgreSQL: the hook's lock holds the second back, and the second, once the
 * first commits, counts what it left.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RemovalPhase::class)]
final class ConcurrentRevocationTest extends TestCase
{
    use RacesAnotherSession;

    /** @var list<string> The tables the races write. */
    private const array TABLES = ['authorizable_roles', 'roles', 'stub_grantees', 'stub_tenants'];

    /**
     * While one revocation's hook holds the tenant's lock, a second's hook
     * waits for it, so the two never count the holders at once.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheHookLockHoldsBackASecondRevocation(): void
    {
        $this->raceOrSkip(self::TABLES, function (): void {
            [$tenant, $role, $first, $second] = $this->twoHolders();

            self::assertWaits(
                'delete',
                'authorizable_roles',
                static fn (): int => self::grants()->revokeRole($first, $role, tenant: $tenant),
                static fn (Connection $other) => (new KeepsAHolder(GrantChanges::key($role)))->beforeRemoval(self::removalOf($second, $role, $tenant)),
            );

            self::assertSame([$second->getKey()], self::holders($role));
            self::assertRefused(static fn (): int => self::grants()->revokeRole($second, $role, tenant: $tenant));
        });
    }

    /**
     * A revocation another session commits after the call's first read, which
     * fixes its snapshot on MySQL, is counted by the hook's locking read, so
     * the call is refused rather than taking the last holder.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevocationCommittedMeanwhileIsCounted(): void
    {
        $this->raceOrSkip(self::TABLES, function (): void {
            [$tenant, $role, $first, $second] = $this->twoHolders();

            self::assertRefused(static fn (): mixed => self::afterFirstRead(
                static fn (): int => self::grants()->revokeRole($first, $role, tenant: $tenant),
                static fn (Connection $other): int => $other->table('authorizable_roles')->where('authorizable_id', $second->getKey())->delete(),
            ));

            self::assertSame([$first->getKey()], self::holders($role));
        });
    }

    /**
     * Run the races outside the test's transaction, so a call sees what another
     * session commits; SQLite, which skips them, keeps its transaction.
     *
     * @return list<string|null>
     */
    #[\Override]
    protected function connectionsToTransact(): array
    {
        /** @var list<string|null> $connections */
        $connections = parent::connectionsToTransact();

        return DB::connection()->getDriverName() === 'sqlite' ? $connections : [];
    }

    /**
     * Bind the hook keeping a holder of a new role and grant it to two grantees
     * in a new tenant; return the tenant, the role and the grantees.
     *
     * @return array{\Tests\Feature\Stubs\StubTenant, \SineMacula\Laravel\Authorization\Models\Role, \Tests\Feature\Stubs\StubGrantee, \Tests\Feature\Stubs\StubGrantee}
     *
     * @throws \Throwable
     */
    private function twoHolders(): array
    {
        $tenant = StubTenant::query()->create(['id' => 'acct1', 'name' => 'acct1']);
        $role   = Role::query()->create(['name' => 'owner']);
        $first  = StubGrantee::query()->create(['id' => 'first']);
        $second = StubGrantee::query()->create(['id' => 'second']);

        self::grants()->grantRole($first, $role, tenant: $tenant);
        self::grants()->grantRole($second, $role, tenant: $tenant);

        $this->app?->instance(GrantRemovalHook::class, new KeepsAHolder(GrantChanges::key($role)));

        return [$tenant, $role, $first, $second];
    }

    /**
     * Assert the call is refused by the hook.
     *
     * @param  \Closure(): mixed  $call
     * @return void
     */
    private static function assertRefused(\Closure $call): void
    {
        try {
            $call();
        } catch (GrantRefusedException $refusal) {
            self::assertSame('The tenant keeps a holder of the role.', $refusal->getMessage());

            return;
        }

        self::fail('The last holder was revoked.');
    }

    /**
     * Return the removal of the grantee's grant of the role in the tenant, as a
     * second revocation's hook is handed it.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $grantee
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \Tests\Feature\Stubs\StubTenant  $tenant
     * @return \SineMacula\Laravel\Authorization\Hooks\GrantRemoval
     */
    private static function removalOf(StubGrantee $grantee, Role $role, StubTenant $tenant): GrantRemoval
    {
        $change = new RemovedGrant('authorization:role.revoke', GrantedTarget::of($role), Reference::of($tenant), null, new GrantTerms(true, null));

        return GrantRemoval::of(Operation::begin(), Reference::of($grantee), [$change], CarbonImmutable::now('UTC'));
    }

    /**
     * Return the keys of the grantees holding the role, in order.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return list<string>
     */
    private static function holders(Role $role): array
    {
        $keys = DB::table('authorizable_roles')->where('role_id', $role->getKey())->orderBy('authorizable_id')->pluck('authorizable_id')->all();

        return \array_values(\array_map(static fn (mixed $key): string => \is_scalar($key) ? (string) $key : '', $keys));
    }

    /**
     * Return the grant service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\GrantService
     */
    private static function grants(): GrantService
    {
        /** @var \SineMacula\Laravel\Authorization\Services\GrantService */
        return app(GrantService::class);
    }
}
