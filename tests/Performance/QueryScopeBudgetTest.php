<?php

declare(strict_types = 1);

namespace Tests\Performance;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Query\QueryAuthorizer;
use SineMacula\Laravel\Authorization\Query\SchemaInspector;
use SineMacula\Laravel\Authorization\Query\ScopeAnchors;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\MeasuresTime;
use Tests\Concerns\ScopesQueries;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\Fixtures\QueryScoping\GuardedPost;
use Tests\Fixtures\TenantTrees\ParentTenantTree;
use Tests\TestCase;

/**
 * Performance budget for compiling an authorized scope, which runs on every
 * query of a model carrying `AuthorizedScope` and twice for `paginate()`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(QueryAuthorizer::class)]
#[CoversClass(ScopeAnchors::class)]
final class QueryScopeBudgetTest extends TestCase
{
    use MeasuresTime, ScopesQueries;

    /** @var string The tenant type of every tenant in the tree. */
    private const string TEAMS = 'teams';

    /** @var \Tests\Feature\Stubs\StubTenantTree The tenant tree every test grants across. */
    private StubTenantTree $tree;

    /**
     * Bind a tenant tree the package reads without a query.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->tree = new StubTenantTree;

        $this->app?->instance(TenantTree::class, $this->tree);
    }

    /**
     * Compiling the scope runs as many queries, for the same classes of rows,
     * when each team within the active one holds four times the grants, roles,
     * policies, denied records and grantless teams below it, and twelve teams
     * elsewhere carry grants, as with one of each.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testCompilingRunsAFixedNumberOfQueriesAsTheGrantsGrow(): void
    {
        $this->grantAcross('small', within: 3, each: 1, elsewhere: 1);

        $small = $this->compileQueries(6);

        $this->grantAcross('large', within: 3, each: 4, elsewhere: 12);

        $large = $this->compileQueries(24);

        self::assertCount(\count($small), $large, "Compiling the scope grew with the grants:\n" . \implode("\n", $large));
    }

    /**
     * With a tree kept in the database, a page of a list read by a member who
     * holds one role in the active tenant costs a fixed number of queries, with
     * the shared store warm and cold, and no more once grantless tenants stand
     * below the active one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAMembersPageRunsAFixedNumberOfQueries(): void
    {
        config()->set('authorization.cache.store', 'array');

        $this->app?->instance(TenantTree::class, new ParentTenantTree);

        $active = new Reference(self::TEAMS, 'active');
        $user   = StubGrantee::create(['id' => 'member']);
        $role   = Role::create(['name' => 'reader', 'tenant_type' => self::TEAMS, 'tenant_id' => 'active']);

        foreach ([GuardedPost::ACTION, 'posts:list', 'posts:export', 'posts:share'] as $name) {
            $role->givePermission(Permission::create(['name' => $name]));
        }

        $user->assignRole($role, null, $active);
        ClosureTenantTree::add($active);
        GuardedPost::query()->withoutGlobalScopes()->create(['tenant_type' => self::TEAMS, 'tenant_id' => 'active']);

        $this->resolveRequest($user, $active);

        GuardedPost::query()->count();

        [$cold, $warm] = [$this->pageQueries(true), $this->pageQueries(false)];

        self::assertLessThanOrEqual(56, \count($cold), \implode("\n", $cold));
        self::assertLessThanOrEqual(26, \count($warm), \implode("\n", $warm));

        foreach (['first', 'second', 'third'] as $id) {
            ClosureTenantTree::add(new Reference(self::TEAMS, $id), $active);
        }

        self::assertSame([\count($cold), \count($warm)], [\count($this->pageQueries(true)), \count($this->pageQueries(false))]);
    }

    /**
     * On PostgreSQL the collations of the authorization tables' tenant columns
     * are read in one query, once a request.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheCollationsAreReadInOneQueryOnPostgres(): void
    {
        if (DB::connection()->getDriverName() !== 'pgsql') {
            self::markTestSkipped('Only PostgreSQL is asked whether a collation is exact.');
        }

        $this->grantAcross('catalogue', within: 1, each: 1, elsewhere: 0);

        $reads = static fn (array $queries): int => \count(\preg_grep('/pg_catalog.*attname in \(\?, \?\)/s', $queries) ?: []);

        self::assertSame(1, $reads($this->compileQueries(2)));
        self::assertSame(0, $reads($this->compileQueries(2, false)));
        self::assertSame(1, $reads($this->compileQueries(2)));
    }

    /**
     * A query of the guarded model compiled at the limits, 64 anchors and 15
     * classes, runs in under five seconds.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testCompilingAtTheAnchorAndScopeLimitsStaysWithinBudget(): void
    {
        $this->grantAcross('limits', within: 6, each: 1, elsewhere: 57);

        self::assertSame(12, GuardedPost::query()->count());

        $elapsed = $this->fastestOf(3, static function (): void {
            GuardedPost::query()->count();
        });

        $this->assertWithinBudget(5.0, $elapsed, "Compiling at the scoping limits exceeded its budget ({$elapsed}s).");
    }

    /**
     * Grant the user `posts:view` across teams below a root of its own, with
     * the given number of further permissions, roles and policies at each team
     * within, each with a post at the team, a post in a grantless team below
     * and a post an attached policy denies the view of, and a post at each team
     * elsewhere, which the root's queries leave out, and resolve the user in
     * its root.
     *
     * @param  string  $root
     * @param  int  $within
     * @param  int  $each
     * @param  int  $elsewhere
     * @return void
     *
     * @throws \Throwable
     */
    private function grantAcross(string $root, int $within, int $each, int $elsewhere): void
    {
        $tree = $this->tree;
        $view = Permission::query()->firstOrCreate(['name' => GuardedPost::ACTION]);
        $user = StubGrantee::create(['id' => $root]);
        $top  = new Reference(self::TEAMS, $root);
        $away = new Reference(self::TEAMS, "{$root}-away");

        $tree->put($top, null)->put($away, null);

        for ($i = 0; $i < $within; $i++) {
            $team = new Reference(self::TEAMS, "{$root}-in-{$i}");

            $tree->put($team, $top);
            $user->givePermission($view, null, $team);

            for ($k = 0; $k < $each; $k++) {
                $name = "{$root}-{$i}-{$k}";
                $role = Role::create(['name' => $name]);

                $below = new Reference(self::TEAMS, "{$name}-below");

                $role->permissions()->attach(Permission::create(['name' => "{$name}:view"])->getKey());
                $tree->put($below, $team);

                $user->givePermission(Permission::create(['name' => "{$name}:edit"]), null, $team);
                $user->assignRole($role, null, $team);
                $user->attachPolicy(self::storedPolicy($name, [['effect' => 'allow', 'actions' => ["{$name}:edit"]]]), null, $team);

                foreach ([$team, $below] as $tenant) {
                    GuardedPost::query()->withoutGlobalScopes()->create(['tenant_type' => self::TEAMS, 'tenant_id' => $tenant->id]);
                }

                $denied = GuardedPost::query()->withoutGlobalScopes()->create(['tenant_type' => self::TEAMS, 'tenant_id' => $team->id]);

                self::attachToResource($denied, [['effect' => 'deny', 'actions' => [GuardedPost::ACTION]]]);
            }
        }

        for ($i = 0; $i < $elsewhere; $i++) {
            $team = new Reference(self::TEAMS, "{$root}-away-{$i}");

            $tree->put($team, $away);
            $user->givePermission($view, null, $team);

            GuardedPost::query()->withoutGlobalScopes()->create(['tenant_type' => self::TEAMS, 'tenant_id' => $team->id]);
        }

        $this->resolveRequest($user, $top);
    }

    /**
     * Return the queries one page of the guarded model runs in a request of its
     * own, the schema known, with the shared store emptied first when asked.
     *
     * @param  bool  $isCold
     * @return list<string>
     */
    private function pageQueries(bool $isCold): array
    {
        if ($isCold) {
            Cache::store('array')->clear();
        }

        $this->app?->forgetInstance(ResolutionCache::class);

        DB::flushQueryLog();
        DB::enableQueryLog();

        self::assertSame(1, GuardedPost::query()->paginate()->total());

        /** @var list<string> $queries */
        $queries = \array_column(DB::getQueryLog(), 'query');

        DB::disableQueryLog();

        return $queries;
    }

    /**
     * Return the queries one count of the guarded model runs, with the
     * resolution cache cold, and the schema unless told, asserting the posts it
     * counts.
     *
     * @param  int  $visible
     * @param  bool  $isSchemaCold
     * @return list<string>
     */
    private function compileQueries(int $visible, bool $isSchemaCold = true): array
    {
        $this->app?->forgetInstance(ResolutionCache::class);

        if ($isSchemaCold) {
            $this->app?->forgetInstance(SchemaInspector::class);
        }

        DB::enableQueryLog();
        DB::flushQueryLog();

        self::assertSame($visible, GuardedPost::query()->count());

        /** @var list<string> $queries */
        $queries = \array_column(DB::getQueryLog(), 'query');

        DB::disableQueryLog();

        return $queries;
    }
}
