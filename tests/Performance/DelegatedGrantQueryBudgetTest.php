<?php

declare(strict_types = 1);

namespace Tests\Performance;

use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\GrantReach;
use SineMacula\Laravel\Authorization\Administration\PossessionLimits;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Query budget of a delegated direct grant: what the possession route reads to
 * prove the actor holds what it grants is read a table at a time, the grant's
 * reach in the query, and every policy found in one more query, so a delegated
 * grant, or a sync's additions, runs the same number of queries however many
 * resource policies and guardrails other tenants and other records have.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(PossessionLimits::class)]
#[CoversClass(GrantReach::class)]
final class DelegatedGrantQueryBudgetTest extends TestCase
{
    /** @var int How many unrelated resource policies and guardrails are stored. */
    private const int UNRELATED = 30;

    /**
     * Freeze time, since what is live is read as of now, so no call reads more
     * for running across a second.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->freezeTime();
    }

    /**
     * A delegated grant in a tenant, platform-wide, and a sync's additions,
     * each run as many queries with thirty unrelated resource policies and
     * guardrails as with none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADelegatedGrantCostsTheSameWhateverElseIsStored(): void
    {
        $actor  = self::administrator();
        $tenant = new Reference('tenant', 'a');
        $calls  = [
            'a grant in a tenant' => static fn (StubGrantee $user): mixed => self::grants()->grantPermission($user, 'posts:edit', actor: $actor, tenant: $tenant),
            'a platform grant'    => static fn (StubGrantee $user): mixed => self::grants()->grantPermission($user, 'posts:edit', actor: $actor),
            'a sync'              => static fn (StubGrantee $user): mixed => self::grants()->syncPermissions($user, ['posts:edit', 'posts:read'], actor: $actor, tenant: $tenant),
        ];

        foreach ($calls as $name => $call) {
            $call(self::user('warm-' . $name));

            $before = self::queriesOf($call, self::user('before-' . $name));

            self::storeUnrelated($name);

            self::assertSame($before, self::queriesOf($call, self::user('after-' . $name)), "{$name} read more once unrelated rows were stored.");
        }
    }

    /**
     * A delegated grant in a tenant, platform-wide, and a sync's additions,
     * each run as many queries when the actor holds roles, policies and
     * boundaries in thirty other tenants as in one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADelegatedGrantCostsTheSameWhereverElseTheActorHoldsAuthority(): void
    {
        $actor  = self::administrator();
        $admin  = StubGrantee::query()->findOrFail('admin');
        $tenant = new Reference('tenant', 'a');
        $calls  = [
            'a grant in a tenant' => static fn (StubGrantee $user): mixed => self::grants()->grantPermission($user, 'posts:edit', actor: $actor, tenant: $tenant),
            'a platform grant'    => static fn (StubGrantee $user): mixed => self::grants()->grantPermission($user, 'posts:edit', actor: $actor),
            'a sync'              => static fn (StubGrantee $user): mixed => self::grants()->syncPermissions($user, ['posts:edit', 'posts:read'], actor: $actor, tenant: $tenant),
        ];

        self::holdElsewhere($admin, 0, 1);

        $before = [];

        foreach ($calls as $name => $call) {
            $call(self::user('warm-' . $name));

            $before[$name] = self::queriesOf($call, self::user('before-' . $name));
        }

        self::holdElsewhere($admin, 1, self::UNRELATED);

        foreach ($calls as $name => $call) {
            self::assertSame($before[$name], self::queriesOf($call, self::user('after-' . $name)), "{$name} read more once the actor held authority elsewhere.");
        }
    }

    /**
     * Give the actor, in each of the other tenants numbered from the first up
     * to the last, a role carrying `posts:read`, a policy denying an action the
     * grants never name, and a boundary allowing everything, none of which
     * limits the grants.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $admin
     * @param  int  $first
     * @param  int  $last
     * @return void
     *
     * @throws \Throwable
     */
    private static function holdElsewhere(StubGrantee $admin, int $first, int $last): void
    {
        $read     = Permission::query()->firstOrCreate(['name' => 'posts:read']);
        $deny     = ['statements' => [['effect' => 'deny', 'actions' => ['billing:refund']]]];
        $boundary = ['statements' => [['effect' => 'allow', 'actions' => ['*']]]];

        for ($index = $first; $index < $last; $index++) {
            $tenant = new Reference('tenant', "elsewhere-{$index}");
            $role   = Role::create(['name' => "elsewhere-{$index}"]);

            RoleService::instance()?->grantPermission($role, $read);

            self::grants()->grantRole($admin, $role, tenant: $tenant);
            self::grants()->attachPolicy($admin, Policy::create(['name' => "elsewhere-deny-{$index}", 'document' => $deny]), tenant: $tenant);
            BoundaryService::instance()?->set($admin, Policy::create(['name' => "elsewhere-boundary-{$index}", 'document' => $boundary]), $tenant);
        }
    }

    /**
     * Store resource policies attached to records of other tenants, and
     * guardrails set on other tenants, none of which limits the grants: each
     * denies an action they never name, and each guardrail allows the rest, so
     * a platform-wide grant, whose reach holds those tenants, is still
     * administered there.
     *
     * @param  string  $batch
     * @return void
     */
    private static function storeUnrelated(string $batch): void
    {
        for ($index = 0; $index < self::UNRELATED; $index++) {
            $deny   = ['effect' => 'deny', 'actions' => ['billing:refund']];
            $policy = Policy::create(['name' => "unrelated-{$batch}-{$index}", 'document' => ['statements' => [$deny]]]);
            $allow  = ['effect' => 'allow', 'actions' => ['*']];
            $cap    = Policy::create(['name' => "unrelated-cap-{$batch}-{$index}", 'document' => ['statements' => [$allow, $deny]]]);
            $tenant = ['tenant_type' => 'tenant', 'tenant_id' => "other-{$batch}-{$index}"];

            $row = [...$tenant, 'created_at' => now(), 'updated_at' => now()];

            $record = ['resource_type' => 'invoices', 'resource_id' => (string) $index, 'include_subtree' => true];

            DB::table('resource_policies')->insert([...$row, 'policy_id' => $policy->id, ...$record]);
            DB::table('guardrails')->insert([...$row, 'policy_id' => $cap->id]);
        }
    }

    /**
     * Count the queries the call makes for the grantee.
     *
     * @param  \Closure(\Tests\Feature\Stubs\StubGrantee): mixed  $call
     * @param  \Tests\Feature\Stubs\StubGrantee  $user
     * @return int
     */
    private static function queriesOf(\Closure $call, StubGrantee $user): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();

        $call($user);

        $count = \count(DB::getQueryLog());

        DB::disableQueryLog();

        return $count;
    }

    /**
     * Return the acting context of an administrator holding every
     * administration action and `posts:*`, platform-wide, and the most senior
     * rank.
     *
     * @return \SineMacula\Laravel\Authorization\Administration\ActingContext
     *
     * @throws \Throwable
     */
    private static function administrator(): ActingContext
    {
        $admin = StubGrantee::create(['id' => 'admin']);

        self::grants()->grantRole($admin, Role::create(['name' => 'chief', 'rank' => 0]));

        foreach (['authorization:*', 'posts:*', 'posts:edit', 'posts:read', PackagePermissions::PERMISSION_GRANT] as $name) {
            Permission::query()->firstOrCreate(['name' => $name]);
        }

        self::grants()->grantPermission($admin, 'authorization:*');
        self::grants()->grantPermission($admin, 'posts:*');

        return ActingContext::for($admin);
    }

    /**
     * Return a new identity with the id.
     *
     * @param  string  $id
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function user(string $id): StubGrantee
    {
        return StubGrantee::create(['id' => $id]);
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
