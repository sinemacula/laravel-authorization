<?php

declare(strict_types = 1);

namespace Tests\Performance;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Events\Role\PermissionGranted;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Fixtures\GrantHooks\RecordingGrantHook;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\TestCase;

/**
 * Query budgets of the syncs: a sync of a role's permissions, or of a grantee's
 * roles or permissions, costs as many queries for ten entries as for two,
 * whether they are new, held, expired or dropped, named or given as models, and
 * whether an actor's authority is weighed for each.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ActingContext::class)]
#[CoversClass(GrantService::class)]
#[CoversClass(RoleService::class)]
final class SyncQueryBudgetTest extends TestCase
{
    /** @var int The most queries a delegated sync of a role's permissions runs. */
    private const int DELEGATED_ROLE_BUDGET = 72;

    /** @var int The most queries a delegated sync of a grantee's rows runs. */
    private const int DELEGATED_GRANTEE_BUDGET = 90;

    /** @var int The most queries a delegated swap of a grantee's role runs. */
    private const int DELEGATED_SWAP_BUDGET = 125;

    /** @var int The most queries MySQL and MariaDB add, whose validation reads each set under the lock too. */
    private const int LOCKED_VALIDATION = 25;

    /** @var list<string> The permissions the syncs list. */
    private array $names = [];

    /**
     * Freeze time, since the live grants are read as of now, bind a tree kept
     * in the database with a tenant below another and store the permissions.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow('2026-07-01 12:00:00');

        $this->app?->instance(TenantTree::class, new ClosureTenantTree);

        ClosureTenantTree::add(new Reference('tenant', 'root'));
        ClosureTenantTree::add(new Reference('tenant', 'a'), new Reference('tenant', 'root'));
        ClosureTenantTree::add(new Reference('tenant', 'below'), new Reference('tenant', 'a'));

        for ($index = 0; $index < 12; $index++) {
            $this->names[] = Permission::query()->create(['name' => "posts:edit-{$index}"])->name;
        }
    }

    /**
     * Unfreeze time.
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
     * Provide a trusted and a delegated caller.
     *
     * @return iterable<string, array{bool}>
     */
    public static function callers(): iterable
    {
        yield 'trusted' => [false];
        yield 'delegated' => [true];
    }

    /**
     * A sync of a role's permissions costs the same for ten as for two, and
     * still dispatches an event for each and raises the version once.
     *
     * @param  bool  $isDelegated
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('callers')]
    public function testASyncOfARolesPermissionsCostsTheSameForAny(bool $isDelegated): void
    {
        $actor = $isDelegated ? self::administrator() : null;
        $sync  = static fn (Role $role, array $permissions): \Closure => static fn (): mixed => self::syncIn($role, $permissions, $actor);
        $costs = [];

        $sync(self::role('warm'), [])();

        foreach ([2, 10] as $count) {
            $role  = self::role("synced-{$count}");
            $names = \array_slice($this->names, 0, $count);

            Event::fake([PermissionGranted::class]);

            $costs['new'][] = self::queriesOf($sync($role, $names));

            Event::assertDispatchedTimes(PermissionGranted::class, $count);
            self::assertSame(2, $role->refresh()->version);

            $costs['held'][]    = self::queriesOf($sync($role, $names));
            $costs['models'][]  = self::queriesOf($sync($role, Permission::query()->whereIn('name', $names)->get()->all()));
            $costs['dropped'][] = self::queriesOf($sync($role, []));

            self::roles()->syncPermissions($role, $names, Carbon::now()->addMinute());

            Carbon::setTestNow(Carbon::now()->addHour());

            $costs['expired'][] = self::queriesOf($sync($role, $names));

            self::assertSame($count, DB::table('role_permissions')->where('role_id', $role->id)->whereNull('expires_at')->count());

            $costs['mixed'][] = self::queriesOf($sync($role, [...\array_slice($names, 1), 'posts:edit-11']));
        }

        self::assertFlat($costs, self::DELEGATED_ROLE_BUDGET);
    }

    /**
     * A sync of a grantee's permissions or roles in a tenant costs the same for
     * ten as for two, the actor holding a role, a policy and a boundary of its
     * own; only a delegated sync of roles costs more, three queries for each.
     *
     * @param  bool  $isDelegated
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('callers')]
    public function testASyncOfAGranteesRowsCostsTheSameForAny(bool $isDelegated): void
    {
        $actor  = $isDelegated ? self::administrator() : null;
        $tenant = new Reference('tenant', 'a');
        $grants = app(GrantService::class);
        $costs  = [];
        $byRole = [];

        for ($index = 0; $index < 10; $index++) {
            self::roles()->syncPermissions(self::role("role-{$index}"), [$this->names[$index]]);
        }

        $named = static fn (int $count): array => \array_map(static fn (int $index): string => "role-{$index}", \range(0, $count - 1));
        $roles = static fn (StubGrantee $user, int $count): \Closure => static fn (): mixed => $grants->syncRoles($user, $named($count), actor: $actor, tenant: $tenant);

        $write = static fn (StubGrantee $user, array $names, bool $below): mixed => $grants->syncPermissions($user, $names, actor: $actor, tenant: $tenant, includeSubtree: $below);
        $sync  = static fn (StubGrantee $user, array $names, bool $below = true): \Closure => static fn (): mixed => $write($user, $names, $below);

        $sync(StubGrantee::query()->create(['id' => 'warm']), [])();

        foreach ([2, 10] as $count) {
            $user  = StubGrantee::query()->create(['id' => "user-{$count}"]);
            $names = \array_slice($this->names, 0, $count);

            $costs['new'][]     = self::queriesOf($sync($user, $names));
            $costs['held'][]    = self::queriesOf($sync($user, $names));
            $costs['mixed'][]   = self::queriesOf($sync($user, [...\array_slice($names, 1), 'posts:edit-11']));
            $costs['dropped'][] = self::queriesOf($sync($user, []));
            $costs['node'][]    = self::queriesOf($sync($user, $names, false));

            $byRole[] = self::queriesOf($roles($user, $count));

            self::assertSame($count, DB::table('authorizable_permissions')->where('authorizable_id', $user->getKey())->count());
        }

        self::assertFlat($costs, self::DELEGATED_GRANTEE_BUDGET);

        // The authority of each role an actor hands out is read on its own.
        self::assertSame($isDelegated ? 8 * 3 : 0, $byRole[1] - $byRole[0]);
    }

    /**
     * A delegated swap of a grantee's one role in a tenant, by an owner whose
     * authority is a role held there, a grant and a removal hook bound, stays
     * within its budget, with a cache store or without one.
     *
     * @param  string|null  $store
     * @return void
     *
     * @throws \Throwable
     */
    #[TestWith([null])]
    #[TestWith(['array'])]
    public function testADelegatedSwapOfARoleStaysWithinItsBudget(?string $store): void
    {
        config()->set('authorization.cache.store', $store);

        $this->app?->forgetInstance(ResolutionCache::class);

        $tenant  = new Reference('tenant', 'a');
        $grants  = app(GrantService::class);
        $owner   = StubGrantee::query()->create(['id' => 'owner']);
        $user    = StubGrantee::query()->create(['id' => 'user']);
        $carried = ['owner' => ['authorization:*', 'posts:*'], 'manager' => ['posts:edit-0', 'posts:edit-1'], 'member' => ['posts:edit-0']];

        Permission::query()->create(['name' => 'authorization:*']);
        Permission::query()->create(['name' => 'posts:*']);

        foreach (['owner' => 1, 'manager' => 10, 'member' => 20] as $name => $rank) {
            self::roles()->syncPermissions(Role::query()->create(['name' => $name, 'rank' => $rank]), $carried[$name]);
        }

        $grants->grantRole($owner, 'owner', tenant: $tenant, includeSubtree: true);
        $grants->grantRole($user, 'member', tenant: $tenant, includeSubtree: true);

        $this->app?->instance(GrantHook::class, new RecordingGrantHook);
        $this->app?->instance(GrantRemovalHook::class, new RecordingRemovalHook);

        $swap = static fn (): mixed => $grants->syncRoles($user, ['manager'], actor: ActingContext::for($owner), tenant: $tenant, includeSubtree: true);

        self::assertLessThanOrEqual(self::budget(self::DELEGATED_SWAP_BUDGET), TenantScope::within($tenant, null, static fn (): int => self::queriesOf($swap)));
        self::assertSame(['manager'], Role::query()->whereIn('id', DB::table('authorizable_roles')->where('authorizable_id', 'user')->pluck('role_id'))->pluck('name')->all());
    }

    /**
     * Sync the role's permissions in the tenant that owns it.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  array<int, \SineMacula\Laravel\Authorization\Models\Permission|string>  $permissions
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return mixed
     *
     * @throws \Throwable
     */
    private static function syncIn(Role $role, array $permissions, ?ActingContext $actor): mixed
    {
        return TenantScope::within(new Reference('tenant', 'a'), null, static fn (): mixed => self::roles()->syncPermissions($role, $permissions, actor: $actor));
    }

    /**
     * Assert each cost is the same for either count and within the budget.
     *
     * @param  array<string, list<int>>  $costs
     * @param  int  $budget
     * @return void
     */
    private static function assertFlat(array $costs, int $budget): void
    {
        foreach ($costs as $name => $cost) {
            self::assertSame($cost[0], $cost[1], $name);
            self::assertLessThanOrEqual(self::budget($budget), $cost[1], $name);
        }
    }

    /**
     * Return the budget on the database the tests run on.
     *
     * @param  int  $budget
     * @return int
     */
    private static function budget(int $budget): int
    {
        return \in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb'], true) ? $budget + self::LOCKED_VALIDATION : $budget;
    }

    /**
     * Count the queries the call makes.
     *
     * @param  \Closure(): mixed  $call
     * @return int
     */
    private static function queriesOf(\Closure $call): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();

        $call();

        $count = \count(DB::getQueryLog());

        DB::disableQueryLog();

        return $count;
    }

    /**
     * Return a new role with the name, a tenant's own, junior to the
     * administrator.
     *
     * @param  string  $name
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function role(string $name): Role
    {
        return Role::query()->create(['name' => $name, 'rank' => 5, 'tenant_type' => 'tenant', 'tenant_id' => 'a']);
    }

    /**
     * Return the acting context of an administrator holding every
     * administration action and `posts:*`, platform-wide, the most senior rank,
     * a policy and a boundary.
     *
     * @return \SineMacula\Laravel\Authorization\Administration\ActingContext
     *
     * @throws \Throwable
     */
    private static function administrator(): ActingContext
    {
        $admin  = StubGrantee::query()->create(['id' => 'admin']);
        $grants = app(GrantService::class);
        $deny   = ['statements' => [['effect' => 'deny', 'actions' => ['billing:refund']]]];
        $all    = ['statements' => [['effect' => 'allow', 'actions' => ['*']]]];

        $grants->grantRole($admin, Role::query()->create(['name' => 'chief', 'rank' => 0]));
        $grants->attachPolicy($admin, Policy::query()->create(['name' => 'no-refunds', 'document' => $deny]));

        foreach (['authorization:*', 'posts:*'] as $name) {
            $grants->grantPermission($admin, Permission::query()->create(['name' => $name]));
        }

        BoundaryService::instance()?->set($admin, Policy::query()->create(['name' => 'boundary', 'document' => $all]));

        return ActingContext::for($admin);
    }

    /**
     * Return the role service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\RoleService
     */
    private static function roles(): RoleService
    {
        return app(RoleService::class);
    }
}
