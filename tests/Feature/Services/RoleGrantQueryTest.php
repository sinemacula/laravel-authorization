<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException;
use SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Resolvers\FlatTenantTree;
use SineMacula\Laravel\Authorization\Services\GrantedRole;
use SineMacula\Laravel\Authorization\Services\RoleGrant;
use SineMacula\Laravel\Authorization\Services\RoleGrantQuery;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Concerns\ActsAsTenant;
use Tests\Concerns\RefusesThePackage;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\Concerns\UsesAnAuthorizationConnection;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubSecondGrantee;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\TestCase;

/**
 * Feature tests for `RoleGrantQuery`, which lists the live role grants of many
 * grantees.
 *
 * The tree is `org1` over `acct1` and `acct2`, `acct1` over `team1`, and
 * `org2`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleGrantQuery::class)]
#[CoversClass(RoleGrant::class)]
#[CoversClass(GrantedRole::class)]
final class RoleGrantQueryTest extends TestCase
{
    use ActivatesBreakGlass, ActsAsTenant, RefusesThePackage, StoresDeclaredRoles, UsesAnAuthorizationConnection;

    /**
     * For a tenant, a grantee's grants are listed when they apply in it or are
     * made below it, and never a sibling's, nor one above it that stays there.
     *
     * @return void
     */
    public function testATenantsGrantsAreThoseThatApplyInItOrAreMadeBelowIt(): void
    {
        $this->tree();

        $user = self::grantee('user');

        foreach ([null, 'org1', 'acct1', 'team1', 'acct2', 'org2'] as $tenant) {
            self::grant($user, 'reaching', $tenant);
            self::grant($user, 'staying', $tenant, isSubtree: false);
        }

        $expected = [
            'org1' => [
                'reaching@-', 'reaching@acct1', 'reaching@acct2', 'reaching@org1', 'reaching@team1',
                'staying@-', 'staying@acct1', 'staying@acct2', 'staying@org1', 'staying@team1',
            ],
            'acct1' => ['reaching@-', 'reaching@acct1', 'reaching@org1', 'reaching@team1', 'staying@-', 'staying@acct1', 'staying@team1'],
            'team1' => ['reaching@-', 'reaching@acct1', 'reaching@org1', 'reaching@team1', 'staying@-', 'staying@team1'],
            'org2'  => ['reaching@-', 'reaching@org2', 'staying@-', 'staying@org2'],
        ];

        foreach ($expected as $tenant => $listed) {
            self::assertSame([$listed], self::described(self::grants()->forTenant([$user], self::tenant($tenant))), $tenant);
        }

        self::assertCount(12, self::grants()->acrossAllTenants([$user])[0]);
    }

    /**
     * With no tenant above or below another, a tenant's grants are its own and
     * the platform's.
     *
     * @return void
     */
    public function testAFlatTreeListsTheTenantsOwnAndThePlatforms(): void
    {
        $this->app?->instance(TenantTree::class, new FlatTenantTree);

        $user = self::grantee('user');

        foreach ([null, 'org1', 'acct1'] as $tenant) {
            self::grant($user, 'editor', $tenant);
        }

        self::assertSame([['editor@-', 'editor@org1']], self::described(self::grants()->forTenant([$user], self::tenant('org1'))));
    }

    /**
     * An entry holds the role as stored and the scope of the grant, and one
     * role granted in two scopes is two entries.
     *
     * @return void
     */
    public function testAnEntryHoldsTheRoleAndTheScopeOfItsGrant(): void
    {
        $this->tree();

        $user   = self::grantee('user');
        $expiry = Carbon::parse('2099-01-02 03:04:05', 'Europe/Paris');
        $lead   = Role::create(['name' => 'shift-lead', 'display_name' => 'Shift Lead', 'guard' => 'web', 'tenant_type' => 'tenant', 'tenant_id' => 'org1']);
        $plain  = self::declaredRole('team.plain', 'plain');

        $user->assignRole($plain);
        self::insertGrant($user, $lead, ['tenant_type' => 'tenant', 'tenant_id' => 'acct1', 'include_subtree' => false, 'application' => 'admin', 'expires_at' => $expiry->utc()]);
        self::insertGrant($user, $lead, ['tenant_type' => 'tenant', 'tenant_id' => 'team1']);

        $role   = new GrantedRole($lead->id, 'shift-lead', 'Shift Lead', 'web', self::tenant('org1'));
        $listed = [
            new RoleGrant(new GrantedRole($plain->id, 'plain', null, null, null, 'team.plain'), null, true, null, null),
            new RoleGrant($role, self::tenant('acct1'), false, 'admin', $expiry->utc()->toImmutable()),
            new RoleGrant($role, self::tenant('team1'), true, null, null),
        ];

        self::assertEquals([$listed], self::grants()->acrossAllTenants([$user]));
        self::assertEquals([$listed], self::grants()->forTenant([$user], self::tenant('acct1')));
        self::assertSame('UTC', $listed[1]->expiresAt?->getTimezone()->getName());
    }

    /**
     * A grantee's grants are listed by role name, then by the role and where it
     * was granted.
     *
     * @return void
     */
    public function testTheGrantsAreListedByRoleThenByWhereTheyWereMade(): void
    {
        $user   = self::grantee('user');
        $first  = Role::create(['id' => '01a1b0c0-0000-7000-8000-000000000001', 'name' => 'editor', 'guard' => 'web']);
        $second = Role::create(['id' => '01a1b0c0-0000-7000-8000-000000000002', 'name' => 'editor', 'guard' => 'api']);
        $author = Role::create(['id' => '01a1b0c0-0000-7000-8000-000000000003', 'name' => 'author']);

        $scopes = [
            [$second, 'team', 'a', 'admin'],
            [$first, 'team', 'b', 'admin'],
            [$first, 'team', 'a', 'site'],
            [$first, 'team', 'a', 'admin'],
            [$first, 'org', 'c', 'admin'],
            [$author, 'team', 'z', 'site'],
        ];

        foreach ($scopes as [$role, $type, $id, $application]) {
            self::insertGrant($user, $role, ['tenant_type' => $type, 'tenant_id' => $id, 'application' => $application]);
        }

        $listed = \array_map(
            static fn (RoleGrant $grant): string => \implode(' ', [$grant->role->name, $grant->role->guard, $grant->tenant?->type, $grant->tenant?->id, $grant->application]),
            self::grants()->acrossAllTenants([$user])[0] ?? [],
        );

        self::assertSame(
            ['author  team z site', 'editor web org c admin', 'editor web team a admin', 'editor web team a site', 'editor web team b admin', 'editor api team a admin'],
            $listed,
        );
    }

    /**
     * Only the rows of the grantees asked about are read.
     *
     * @return void
     */
    public function testOnlyTheGranteesRowsAreRead(): void
    {
        foreach (['user', 'other'] as $key) {
            self::grant(self::grantee($key), 'editor', null);
        }

        $read = null;

        DB::listen(static function (QueryExecuted $query) use (&$read): void {
            $read = $query;
        });

        self::grants()->acrossAllTenants([Reference::of(StubGrantee::query()->findOrFail('user'))]);

        self::assertInstanceOf(QueryExecuted::class, $read);
        self::assertCount(1, DB::select($read->sql, $read->bindings));
    }

    /**
     * Every grantee is answered under its own key, one given twice both times
     * and one with no grant by an empty list, and grantees sharing a key under
     * another type are told apart.
     *
     * @return void
     */
    public function testEveryGranteeIsAnsweredUnderItsKey(): void
    {
        $this->tree();

        $user  = self::grantee('user');
        $other = StubSecondGrantee::query()->create(['id' => 'user']);

        self::grant($user, 'editor', 'acct1');
        $other->assignRole(Role::create(['name' => 'viewer']));

        $grantees = ['first' => $user, 7 => $other, 'none' => self::grantee('none'), 'again' => Reference::of($user)];
        $expected = ['first' => ['editor@acct1'], 7 => ['viewer@-'], 'none' => [], 'again' => ['editor@acct1']];

        self::assertSame($expected, self::described(self::grants()->forTenant($grantees, self::tenant('org1'))));
        self::assertSame($expected, self::described(self::grants()->acrossAllTenants($grantees)));
    }

    /**
     * An expired grant, a break-glass activation, a permission held directly
     * and a row or role naming half a tenant are never listed.
     *
     * @return void
     */
    public function testWhatIsNotALiveRoleGrantIsNotListed(): void
    {
        $this->tree();
        config()->set('authorization.break_glass.enabled', true);

        $user = self::grantee('user');
        $role = Role::create(['name' => 'editor']);

        $user->givePermission(Permission::create(['name' => 'posts:create']));
        self::activate($user, $role);
        self::insertGrant($user, $role, ['expires_at' => Carbon::now('UTC')->subSecond()]);
        self::insertGrant($user, $role, ['tenant_type' => 'tenant']);
        self::insertGrant($user, $role, ['tenant_id' => 'org1']);

        $half = Role::create(['name' => 'half']);
        self::insertGrant($user, $half);
        DB::table('roles')->where('id', $half->id)->update(['tenant_type' => 'tenant']);

        self::assertSame([[]], self::grants()->forTenant([$user], self::tenant('org1')));
        self::assertSame([[]], self::grants()->acrossAllTenants([$user]));
    }

    /**
     * A role the tenant in place cannot see is still listed.
     *
     * @return void
     */
    public function testTheTenantInPlaceNeverLimitsTheAnswer(): void
    {
        $this->tree();

        $user = self::grantee('user');
        $role = Role::create(['name' => 'lead', 'tenant_type' => 'tenant', 'tenant_id' => 'team1']);

        self::insertGrant($user, $role, ['tenant_type' => 'tenant', 'tenant_id' => 'team1']);

        $this->actAsTenant(self::createTenant('elsewhere'));

        self::assertNull(Role::query()->find($role->id));
        self::assertSame([['lead@team1']], self::described(self::grants()->forTenant([$user], self::tenant('org1'))));
        self::assertSame([['lead@team1']], self::described(self::grants()->acrossAllTenants([$user])));
    }

    /**
     * The most grantees a call takes are answered, one more is refused, and
     * none are answered without reading a grant.
     *
     * @return void
     */
    public function testTheGranteesAreLimited(): void
    {
        $user     = self::grantee('user');
        $grantees = \array_fill(0, RoleGrantQuery::MAX_GRANTEES, $user);

        self::assertCount(RoleGrantQuery::MAX_GRANTEES, self::grants()->acrossAllTenants($grantees));

        DB::enableQueryLog();

        self::assertSame([], self::grants()->acrossAllTenants([]));
        self::assertSame([], DB::getQueryLog());

        $this->expectException(TooManyGranteesException::class);

        self::grants()->acrossAllTenants([...$grantees, $user]);
    }

    /**
     * A grantee that names no record is refused, never answered with no grants.
     *
     * @return void
     */
    public function testAGranteeWithoutAKeyIsRefused(): void
    {
        $this->expectException(InvalidGranteeException::class);

        self::grants()->acrossAllTenants([new StubGrantee]);
    }

    /**
     * The grants are read on the package's write connection, with its table
     * prefix, so a replica that lags never hides one.
     *
     * @return void
     *
     * @throws \LogicException
     */
    public function testTheGrantsAreReadOnThePackagesWriteConnection(): void
    {
        $this->app?->instance(TenantTree::class, new FlatTenantTree);
        $this->useAnAuthorizationConnection('app_');

        $user = self::grantee('user');

        self::grant($user, 'editor', 'org1');

        self::authorizationConnection()->setReadPdo(static fn (): never => throw new \LogicException('The read connection was used.'));

        self::assertSame([['editor@org1']], self::described(self::grants()->forTenant([$user], self::tenant('org1'))));
        self::assertSame([['editor@org1']], self::described(self::grants()->acrossAllTenants([$user])));
    }

    /**
     * Both reads refuse while the package refuses.
     *
     * @return void
     */
    public function testBothReadsRefuseOnceThePackageRefuses(): void
    {
        $this->refuseThePackage();

        $this->assertEachRefused([
            'forTenant'        => static fn () => self::grants()->forTenant([], self::tenant('org1')),
            'acrossAllTenants' => static fn () => self::grants()->acrossAllTenants([]),
        ]);
    }

    /**
     * Bind the closure-table tree and seed it.
     *
     * @return void
     */
    private function tree(): void
    {
        $this->app?->instance(TenantTree::class, new ClosureTenantTree);

        ClosureTenantTree::add(self::tenant('org1'));
        ClosureTenantTree::add(self::tenant('acct1'), self::tenant('org1'));
        ClosureTenantTree::add(self::tenant('acct2'), self::tenant('org1'));
        ClosureTenantTree::add(self::tenant('team1'), self::tenant('acct1'));
        ClosureTenantTree::add(self::tenant('org2'));
    }

    /**
     * Describe each entry as its role's name and its tenant's key, sorted.
     *
     * @param  array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>  $grants
     * @return array<array-key, list<string>>
     */
    private static function described(array $grants): array
    {
        return \array_map(static function (array $listed): array {
            $names = \array_map(static fn (RoleGrant $grant): string => $grant->role->name . '@' . ($grant->tenant->id ?? '-'), $listed);

            \sort($names);

            return $names;
        }, $grants);
    }

    /**
     * Grant the grantee the role of the name in the tenant, or platform-wide.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $grantee
     * @param  string  $role
     * @param  string|null  $tenant
     * @param  bool  $isSubtree
     * @return void
     */
    private static function grant(StubGrantee $grantee, string $role, ?string $tenant, bool $isSubtree = true): void
    {
        $grantee->assignRole(Role::query()->firstOrCreate(['name' => $role]), null, $tenant === null ? null : self::tenant($tenant), $isSubtree);
    }

    /**
     * Write a role grant as it is, platform-wide unless the columns say
     * otherwise.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $grantee
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  array<string, mixed>  $columns
     * @return void
     */
    private static function insertGrant(StubGrantee $grantee, Role $role, array $columns = []): void
    {
        DB::table('authorizable_roles')->insert(['role_id' => $role->id, 'authorizable_type' => $grantee->getMorphClass(), 'authorizable_id' => $grantee->getKey(), ...$columns]);
    }

    /**
     * Create a grantee with the key.
     *
     * @param  string  $key
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function grantee(string $key): StubGrantee
    {
        return StubGrantee::query()->create(['id' => $key]);
    }

    /**
     * Return the reference to a fixture tenant.
     *
     * @param  string  $id
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     */
    private static function tenant(string $id): Reference
    {
        return new Reference('tenant', $id);
    }

    /**
     * Return the query under test.
     *
     * @return \SineMacula\Laravel\Authorization\Services\RoleGrantQuery
     */
    private static function grants(): RoleGrantQuery
    {
        return app(RoleGrantQuery::class);
    }
}
