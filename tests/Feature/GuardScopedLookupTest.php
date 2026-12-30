<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\GuardScopedLookup;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;
use Tests\Concerns\ActsAsTenant;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\TestCase;

/**
 * Feature tests for the precedence `GuardScopedLookup::findForGuard()` and
 * `allForGuard()` apply when several rows answer a name: the current tenant's
 * row over the platform's, then a row for the guard over a guard-agnostic one,
 * then the primary key.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(GuardScopedLookup::class)]
final class GuardScopedLookupTest extends TestCase
{
    use ActsAsTenant;

    /**
     * Each of the four rows that can answer a role name is found in turn, as
     * the ones that outrank it are removed: the tenant's row for the guard, the
     * tenant's guard-agnostic row, the platform's row for the guard and the
     * platform's guard-agnostic row.
     *
     * @return void
     */
    public function testRolePrecedenceIsTenantThenGuard(): void
    {
        $this->assertPrecedence(Role::class);
    }

    /**
     * Permissions follow the same precedence as roles.
     *
     * @return void
     */
    public function testPermissionPrecedenceIsTenantThenGuard(): void
    {
        $this->assertPrecedence(Permission::class);
    }

    /**
     * Another tenant's row is never found, even when it is the only row for the
     * guard.
     *
     * @return void
     */
    public function testAnotherTenantsRowIsNeverFound(): void
    {
        $tenantA = self::createTenant('tenant-a');
        $tenantB = self::createTenant('tenant-b');

        $platform = Role::query()->create(['name' => 'editor', 'guard' => null]);
        Role::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenantB));

        $this->actAsTenant($tenantA);

        self::assertSame($platform->id, GuardScopedLookup::findForGuard(Role::class, 'editor', 'web')?->getKey());
    }

    /**
     * Given a tenant, the rows visible in that tenant answer, ranked as the
     * tenant scope ranks them, whichever tenant is current.
     *
     * @return void
     */
    public function testATenantNamedReplacesTheCurrentOne(): void
    {
        $tenantA  = self::createTenant('tenant-a');
        $tenantB  = self::createTenant('tenant-b');
        $platform = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $owned    = Role::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenantA));

        Role::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenantB));

        $this->actAsTenant($tenantB);

        $keys = static fn (array $models): array => \array_map(static fn (Model $model): mixed => $model->getKey(), $models);

        self::assertSame([$owned->id, $platform->id], $keys(GuardScopedLookup::allForGuard(Role::class, 'editor', 'web', new Reference($tenantA->getMorphClass(), 'tenant-a'))));
        self::assertCount(2, GuardScopedLookup::allForGuard(Role::class, 'editor', 'web'));
    }

    /**
     * Several names are read in one query, each answered by the rows it is
     * answered by alone, in the same order; a name no row answers is left out.
     *
     * @return void
     */
    public function testSeveralNamesAreReadTogether(): void
    {
        $tenant = self::createTenant('tenant-a');

        foreach (['editor', 'viewer', '123'] as $name) {
            Role::query()->create(['name' => $name]);
            Role::query()->create(['name' => $name, 'guard' => 'web']);
            Role::query()->create(['name' => $name, 'guard' => 'web'] + self::ownedBy($tenant));
        }

        Role::query()->create(['name' => 'editor', 'guard' => 'api']);

        $scope = new Reference($tenant->getMorphClass(), 'tenant-a');
        $keys  = static fn (array $models): array => \array_map(static fn (Model $model): mixed => $model->getKey(), $models);
        $alone = static fn (string $name): array => $keys(GuardScopedLookup::allForGuard(Role::class, $name, 'web', $scope));

        DB::enableQueryLog();

        $found = GuardScopedLookup::eachForGuard(Role::class, ['viewer', '123', 'editor'], 'web', $scope);

        self::assertCount(1, DB::getQueryLog());
        self::assertEquals(['viewer' => $alone('viewer'), 123 => $alone('123'), 'editor' => $alone('editor')], \array_map($keys, $found));
        self::assertCount(3, $found['editor']);

        DB::flushQueryLog();

        self::assertSame(['editor' => $alone('editor')], \array_map($keys, GuardScopedLookup::eachForGuard(Role::class, ['editor', 'ghost'], 'web', $scope)));
    }

    /**
     * Nothing is returned for names apart only in case, which a database may
     * hold alike, so each is asked alone.
     *
     * @return void
     */
    public function testNamesApartOnlyInCaseAreLeftToBeAskedAlone(): void
    {
        Role::query()->create(['name' => 'editor', 'guard' => 'web']);

        self::assertSame([], GuardScopedLookup::eachForGuard(Role::class, ['editor', 'Editor'], 'web', new TenantChain));
    }

    /**
     * Given an empty chain, only the platform's row answers, whichever tenant
     * is current.
     *
     * @return void
     */
    public function testAnEmptyChainFindsOnlyThePlatformRow(): void
    {
        $tenant   = self::createTenant('tenant-a');
        $platform = Role::query()->create(['name' => 'editor', 'guard' => 'web']);

        Role::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenant));

        $this->actAsTenant($tenant);

        $found = GuardScopedLookup::allForGuard(Role::class, 'editor', 'web', new TenantChain);

        self::assertSame([$platform->id], \array_map(static fn (Model $model): mixed => $model->getKey(), $found));
    }

    /**
     * Below other tenants in the bound tree, the nearest owner's row wins: the
     * tenant's, then each ancestor's in turn, then the platform's, for the
     * current tenant and for one named alike.
     *
     * @return void
     */
    public function testTheNearestOwnersRowWins(): void
    {
        [$account, $org, $group] = \array_map(self::createTenant(...), ['account', 'org', 'group']);

        $this->app?->instance(TenantTree::class, (new StubTenantTree)->put(Reference::of($account), Reference::of($org))->put(Reference::of($org), Reference::of($group)));

        $rows = [];

        foreach (['platform' => null, 'group' => $group, 'account' => $account, 'org' => $org] as $owner => $tenant) {
            $rows[$owner] = Role::query()->withoutGlobalScope(TenantScope::class)->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenant))->id;
        }

        $expected = [$rows['account'], $rows['org'], $rows['group'], $rows['platform']];
        $keys     = static fn (array $models): array => \array_map(static fn (Model $model): mixed => $model->getKey(), $models);

        $this->actAsTenant($account);

        self::assertSame($expected, $keys(GuardScopedLookup::allForGuard(Role::class, 'editor', 'web')));
        self::assertSame($rows['account'], GuardScopedLookup::findForGuard(Role::class, 'editor', 'web')?->getKey());

        $this->actAsTenant(null);

        self::assertSame($expected, $keys(GuardScopedLookup::allForGuard(Role::class, 'editor', 'web', Reference::of($account))));
        self::assertSame([$rows['org'], $rows['group'], $rows['platform']], $keys(GuardScopedLookup::allForGuard(Role::class, 'editor', 'web', Reference::of($org))));
    }

    /**
     * Without a tenant only the platform's rows answer.
     *
     * @return void
     */
    public function testWithoutATenantOnlyThePlatformRowIsFound(): void
    {
        $tenant   = self::createTenant('tenant-a');
        $platform = Role::query()->create(['name' => 'editor', 'guard' => 'web']);

        Role::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenant));

        $this->actAsTenant(null);

        self::assertSame($platform->id, GuardScopedLookup::findForGuard(Role::class, 'editor', 'web')?->getKey());
    }

    /**
     * A row for another guard never answers.
     *
     * @return void
     */
    public function testARowForAnotherGuardIsNeverFound(): void
    {
        Role::query()->create(['name' => 'editor', 'guard' => 'api']);

        self::assertNull(GuardScopedLookup::findForGuard(Role::class, 'editor', 'web'));
    }

    /**
     * Without a guard the configured default guard is used; a given guard
     * overrides it.
     *
     * @return void
     */
    public function testANullGuardMeansTheConfiguredDefault(): void
    {
        config(['authorization.defaults.guard' => 'api']);

        $api = Role::create(['name' => 'editor', 'guard' => 'api']);
        $web = Role::create(['name' => 'editor', 'guard' => 'web']);

        self::assertSame($api->id, GuardScopedLookup::findForGuard(Role::class, 'editor')?->getKey());
        self::assertSame($api->id, GuardScopedLookup::findForGuard(Role::class, 'editor', null)?->getKey());
        self::assertSame($web->id, GuardScopedLookup::findForGuard(Role::class, 'editor', 'web')?->getKey());
    }

    /**
     * When rows tie on owner and guard, as they can on a table without the
     * tenant scope, the lowest primary key wins whatever order the rows were
     * written in.
     *
     * @return void
     */
    public function testPrimaryKeyBreaksATie(): void
    {
        Schema::create('lookup_rows', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('name');
            $table->string('guard')->nullable();
            $table->string('tenant_type')->nullable();
        });

        $row = new class extends Model {
            /** @var bool Ids are written by the test. */
            public $incrementing = false;

            /** @var bool The table has no timestamps. */
            public $timestamps = false;

            /** @var string The key is a string. */
            protected $keyType = 'string';

            /** @var string|null The table the rows live in. */
            protected $table = 'lookup_rows';

            /** @var list<string> Attributes that are mass assignable. */
            protected $fillable = ['id', 'name', 'guard', 'tenant_type'];
        };

        foreach (['row-c', 'row-a', 'row-b'] as $id) {
            $row->newQuery()->create(['id' => $id, 'name' => 'editor', 'guard' => 'web', 'tenant_type' => 'tenant']);
        }

        $found = GuardScopedLookup::findForGuard($row::class, 'editor', 'web')?->getKey();

        Schema::drop('lookup_rows');

        self::assertSame('row-a', $found);
    }

    /**
     * Assert the four-row precedence for the given model class.
     *
     * @param  class-string<\SineMacula\Laravel\Authorization\Models\Permission|\SineMacula\Laravel\Authorization\Models\Role>  $class
     * @return void
     */
    private function assertPrecedence(string $class): void
    {
        $tenant = self::createTenant('tenant-a');

        // Written from the lowest precedence to the highest, so neither the
        // order of the rows nor their keys can be what picks the winner.
        $rows = [
            $class::query()->create(['name' => 'editor', 'guard' => null]),
            $class::query()->create(['name' => 'editor', 'guard' => 'web']),
            $class::query()->create(['name' => 'editor', 'guard' => null] + self::ownedBy($tenant)),
            $class::query()->create(['name' => 'editor', 'guard' => 'web'] + self::ownedBy($tenant)),
        ];

        $this->actAsTenant($tenant);

        $ranked = \array_map(static fn (Model $row): mixed => $row->getKey(), GuardScopedLookup::allForGuard($class, 'editor', 'web'));

        self::assertSame(\array_map(static fn (Model $row): mixed => $row->getKey(), \array_reverse($rows)), $ranked);

        foreach (\array_reverse($rows) as $expected) {
            self::assertSame($expected->getKey(), GuardScopedLookup::findForGuard($class, 'editor', 'web')?->getKey());

            $expected->delete();
        }

        self::assertNull(GuardScopedLookup::findForGuard($class, 'editor', 'web'));
    }
}
