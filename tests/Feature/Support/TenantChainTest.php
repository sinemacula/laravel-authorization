<?php

declare(strict_types = 1);

namespace Tests\Feature\Support;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Enums\DependencyPhase;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\ResolvedTenant;
use SineMacula\Laravel\Authorization\Support\TenantChain;
use Tests\Concerns\ActsAsTenant;
use Tests\Feature\Stubs\StubTenant;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\TestCase;

/**
 * Feature tests for a tenant and its ancestors, and the queries limited to what
 * they see and the grants that reach them.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ResolvedTenant::class)]
#[CoversClass(TenantChain::class)]
final class TenantChainTest extends TestCase
{
    use ActsAsTenant;

    /**
     * A tenant's chain is the tenant, then its ancestors nearest first; the
     * platform's is empty. Two chains are the same when they list the same
     * tenants in the same order.
     *
     * @return void
     */
    public function testTheChainIsTheTenantThenItsAncestors(): void
    {
        [$account, $org, $group] = self::tenants();
        $tree                    = self::tree($account, $org, $group);

        $chain = TenantChain::of($account, $tree);

        self::assertEquals([$account, $org, $group], $chain->tenants);
        self::assertEquals($account, $chain->tenant());
        self::assertSame([], TenantChain::of(null, $tree)->tenants);
        self::assertNull(TenantChain::of(null, $tree)->tenant());
        self::assertNull((new TenantChain)->tenant());
        self::assertTrue($chain->isSameAs(new TenantChain([$account, $org, $group])));
        self::assertFalse($chain->isSameAs(new TenantChain([$account, $group, $org])));
        self::assertFalse($chain->isSameAs(new TenantChain([$account, $org])));
        self::assertFalse($chain->isSameAs(new TenantChain([$account, $org, new Reference('stub_tenant', 'other')])));
        self::assertFalse($chain->isBelow);
        self::assertFalse($chain->isSameAs(TenantChain::of($account, $tree, true)));
        self::assertTrue(TenantChain::of($account, $tree, true)->isBelow);
        self::assertTrue(TenantChain::of($account, $tree, true)->isSameAs(new TenantChain([$account, $org, $group], true)));
        self::assertFalse(TenantChain::of(null, $tree, true)->isBelow);
    }

    /**
     * A chain starts at its tenant alone: not at an ancestor, another tenant of
     * the same type, or the same key of another type; the platform's starts at
     * none.
     *
     * @return void
     */
    public function testAChainIsAtItsOwnTenant(): void
    {
        [$account, $org, $group] = self::tenants();

        $chain = TenantChain::of($account, self::tree($account, $org, $group));

        self::assertTrue($chain->isAt(new Reference($account->type, $account->id)));
        self::assertFalse($chain->isAt($org));
        self::assertFalse($chain->isAt(new Reference('other_tenant', $account->id)));
        self::assertFalse((new TenantChain)->isAt($account));
    }

    /**
     * Whether a tenant is within another is asked of the bound tree; the
     * platform is within no tenant.
     *
     * @return void
     */
    public function testIsWithinAsksTheBoundTree(): void
    {
        [$account, $org, $group] = self::tenants();
        $tree                    = self::tree($account, $org, $group);

        $this->app?->instance(TenantTree::class, $tree);

        self::assertSame($tree, TenantChain::tree());
        self::assertTrue(TenantChain::isWithin($account, $group));
        self::assertTrue(TenantChain::isWithin($account, $account));
        self::assertFalse(TenantChain::isWithin($org, $account));
        self::assertFalse(TenantChain::isWithin(null, $org));
    }

    /**
     * A tenant sees the platform's records and those of every tenant on its
     * chain, grouped so the limit narrows the query; the platform sees its own
     * only.
     *
     * @return void
     */
    public function testOwnersAreThePlatformAndTheChain(): void
    {
        [$account, $org, $group, $sibling] = self::tenants();

        foreach ([null, $account, $org, $group, $sibling] as $owner) {
            Role::query()->withoutGlobalScope(TenantScope::class)->create(['name' => $owner === null ? 'platform' : $owner->id, ...self::owner($owner)]);
        }

        $chain = TenantChain::of($account, self::tree($account, $org, $group));

        $seen = $chain->owners(self::roles()->where('name', '!=', 'group'), 'roles.tenant_type', 'roles.tenant_id');

        self::assertEqualsCanonicalizing(['platform', 'account', 'org'], self::names($seen));
        self::assertSame(['platform'], self::names((new TenantChain)->owners(self::roles(), 'roles.tenant_type', 'roles.tenant_id')));
    }

    /**
     * Platform-wide grants and the tenant's own hold in it, whether they reach
     * below or not; an ancestor's hold only when they reach the tenants below
     * it, and another tenant's never.
     *
     * @return void
     */
    public function testGrantsReachFromAncestorsThatIncludeTheirSubtree(): void
    {
        [$account, $org, $group, $sibling] = self::tenants();
        $role                              = Role::query()->create(['name' => 'editor']);

        foreach ([[null, true], [$account, false], [$org, true], [$group, false], [$sibling, true]] as $index => [$tenant, $subtree]) {
            DB::table('authorizable_roles')->insert([
                'role_id'           => $role->id,
                'authorizable_type' => 'stub_grantee',
                'authorizable_id'   => (string) $index,
                'tenant_type'       => $tenant?->type,
                'tenant_id'         => $tenant?->id,
                'include_subtree'   => $subtree,
            ]);
        }

        $chain = TenantChain::of($account, self::tree($account, $org, $group));
        $query = DB::table('authorizable_roles')->where('authorizable_id', '!=', '2');

        self::assertSame($query, $chain->grants($query, 'authorizable_roles'));
        self::assertEqualsCanonicalizing(['0', '1'], $query->pluck('authorizable_id')->all());
        $every = $chain->grants(DB::table('authorizable_roles'), 'authorizable_roles');

        self::assertEqualsCanonicalizing(['0', '1', '2'], $every->pluck('authorizable_id')->all());
        self::assertSame(['0'], (new TenantChain)->grants(DB::table('authorizable_roles'), 'authorizable_roles')->pluck('authorizable_id')->all());

        // Just below a tenant, its own grants hold only when they reach below,
        // as an ancestor's do.
        $belowAccount = TenantChain::of($account, self::tree($account, $org, $group), true);
        $belowGroup   = TenantChain::of($group, self::tree($account, $org, $group), true);

        self::assertEqualsCanonicalizing(['0', '2'], $belowAccount->grants(DB::table('authorizable_roles'), 'authorizable_roles')->pluck('authorizable_id')->all());
        self::assertSame(['0'], $belowGroup->grants(DB::table('authorizable_roles'), 'authorizable_roles')->pluck('authorizable_id')->all());
        $atGroup = TenantChain::of($group, self::tree($account, $org, $group));

        self::assertEqualsCanonicalizing(['0', '3'], $atGroup->grants(DB::table('authorizable_roles'), 'authorizable_roles')->pluck('authorizable_id')->all());
    }

    /**
     * A row is the platform's only when both its tenant columns are null: one
     * naming half a tenant, a key without a type or a type without a key, is
     * neither the platform's nor any tenant's, so no chain sees a record it
     * owns, and no grant it holds reaches any tenant, whether it reaches below
     * or not.
     *
     * @return void
     */
    public function testARowNamingHalfATenantIsNeitherThePlatformsNorAnyTenants(): void
    {
        [$account, $org, $group] = self::tenants();
        $tree                    = self::tree($account, $org, $group);
        $role                    = Role::query()->create(['name' => 'editor']);

        foreach (['platform' => null, 'account' => $account, 'no-type' => $account, 'no-key' => $account, 'org-no-type' => $org] as $name => $owner) {
            Role::query()->withoutGlobalScope(TenantScope::class)->create(['name' => $name, ...self::owner($owner)]);

            foreach ([true, false] as $subtree) {
                DB::table('authorizable_roles')->insert([
                    'role_id'           => $role->id,
                    'authorizable_type' => 'stub_grantee',
                    'authorizable_id'   => $name . ($subtree ? '' : '-node'),
                    'tenant_type'       => $owner?->type,
                    'tenant_id'         => $owner?->id,
                    'include_subtree'   => $subtree,
                ]);
            }
        }

        foreach (['roles' => 'name', 'authorizable_roles' => 'authorizable_id'] as $table => $column) {
            DB::table($table)->where($column, 'like', '%no-type%')->update(['tenant_type' => null]);
            DB::table($table)->where($column, 'like', 'no-key%')->update(['tenant_id' => null]);
        }

        $platform = self::roles();

        self::assertSame($platform, TenantChain::whereNullTenant($platform, 'roles.tenant_type', 'roles.tenant_id'));
        self::assertEqualsCanonicalizing(['editor', 'platform'], self::names($platform));
        self::assertEqualsCanonicalizing(['editor', 'platform'], self::names((new TenantChain)->owners(self::roles(), 'roles.tenant_type', 'roles.tenant_id')));
        $seen = static fn (?Reference $tenant): array => self::names(
            TenantChain::of($tenant, $tree)->owners(self::roles()->where('name', '!=', 'editor'), 'roles.tenant_type', 'roles.tenant_id'),
        );

        self::assertEqualsCanonicalizing(['platform', 'account'], $seen($account));
        self::assertSame(['platform'], $seen($org));

        $held = static fn (TenantChain $chain): array => $chain->grants(DB::table('authorizable_roles'), 'authorizable_roles')->pluck('authorizable_id')->all();

        self::assertEqualsCanonicalizing(['platform', 'platform-node'], $held(new TenantChain));
        self::assertEqualsCanonicalizing(['platform', 'platform-node', 'account', 'account-node'], $held(TenantChain::of($account, $tree)));
        self::assertEqualsCanonicalizing(['platform', 'platform-node', 'account'], $held(TenantChain::of($account, $tree, true)));
        self::assertEqualsCanonicalizing(['platform', 'platform-node'], $held(TenantChain::of($org, $tree)));
    }

    /**
     * Records are ordered nearest owner first: the tenant's, each ancestor's in
     * turn, then the platform's; the platform's chain leaves the order alone.
     *
     * @return void
     */
    public function testNearestOwnerComesFirst(): void
    {
        [$account, $org, $group] = self::tenants();

        foreach ([$group, null, $account, $org] as $owner) {
            Role::query()->withoutGlobalScope(TenantScope::class)->create(['name' => 'editor', ...self::owner($owner)]);
        }

        $grammar = DB::connection()->getQueryGrammar();
        $chain   = TenantChain::of($account, self::tree($account, $org, $group));
        $query   = self::roles();

        self::assertSame($query, $chain->nearestFirst($query, $grammar->wrap('roles.tenant_type'), $grammar->wrap('roles.tenant_id')));
        self::assertSame(['account', 'org', 'group', null], $query->pluck('tenant_id')->all());

        $unordered = self::roles();

        (new TenantChain)->nearestFirst($unordered, 'tenant_type', 'tenant_id');

        self::assertNull($unordered->getQuery()->orders);
    }

    /**
     * Within a batch of checks, the tree is asked for a tenant's ancestors, and
     * whether a tenant is within another, once for each tenant or pair, unless
     * the ancestors are read afresh; outside one, and with no resolution cache,
     * it is asked every time.
     *
     * @return void
     */
    public function testWithinABatchTheTreeIsAskedEachQuestionOnce(): void
    {
        $account = new Reference('stub_tenant', 'account');
        $org     = new Reference('stub_tenant', 'org');
        $other   = new Reference('stub_tenant', 'other');
        $tree    = (new StubTenantTree)->put($account, $org);
        $cache   = new ResolutionCache;

        $this->app?->instance(TenantTree::class, $tree);
        $this->app?->instance(ResolutionCache::class, $cache);

        $answers = $cache->batch(static fn (): array => [
            TenantChain::of($account, $tree)->tenants,
            TenantChain::of($account, $tree, true)->tenants,
            TenantChain::isWithin($account, $org),
            TenantChain::isWithin($account, $org),
            TenantChain::isWithin($account, $other),
            TenantChain::of($org, $tree)->tenants,
            TenantChain::of($account, $tree, false, true)->tenants,
        ]);

        self::assertEquals([[$account, $org], [$account, $org], true, true, false, [$org]], \array_slice($answers, 0, 6));
        self::assertSame(5, $tree->reads);

        TenantChain::of($account, $tree);
        TenantChain::isWithin($account, $org);

        self::assertSame(7, $tree->reads);

        $this->app?->offsetUnset(ResolutionCache::class);

        self::assertTrue(TenantChain::isWithin($account, $org));
        self::assertEquals([$account, $org], TenantChain::of($account, $tree)->tenants);
        self::assertFalse(TenantChain::isWithin(null, $org));
        self::assertSame(9, $tree->reads);
    }

    /**
     * Inside a delegated operation, a tenant's chain is the one pinned, however
     * it is asked for, though the tree has moved since, until it is read afresh
     * or the pins are validated.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADelegatedOperationReadsTheChainItPinned(): void
    {
        [$account, $org, $group] = self::tenants();
        $tree                    = self::tree($account, $org, $group);
        $holder                  = new ResolvedTenant(self::createStub(SubjectResolver::class), $account);
        $below                   = new ResolvedTenant(self::createStub(SubjectResolver::class), $account, isBelow: true);

        $this->app?->instance(TenantTree::class, $tree);

        // Held from before the operation, as a request's checks leave it.
        self::assertEquals([$account, $org, $group], $holder->chain($tree)->tenants);

        $tree->put($org, null);

        $operation = new Operation('op', new Reference('user', 'admin'), CarbonImmutable::now('UTC'), false);

        OperationScope::run($operation, static function () use ($account, $org, $group, $tree, $holder, $below): void {
            $pins = OperationScope::delegatedPins();

            $pins->lockChains(DependencyPhase::ACTOR, $account);

            self::assertEquals([$account, $org], $holder->chain($tree)->tenants);
            self::assertTrue($below->chain($tree)->isBelow);

            $tree->put($account, $group);

            self::assertEquals([$account, $org], $holder->refreshChain($tree)->tenants);
            self::assertEquals([$account, $org], TenantChain::of($account, $tree)->tenants);
            self::assertTrue(TenantChain::of($account, $tree, true)->isBelow);
            self::assertSame([true, true, false], [
                TenantChain::isWithin($account, $account), TenantChain::isWithin($account, $org), TenantChain::isWithin($account, $group),
            ]);
            self::assertFalse(TenantChain::isWithin($account, new Reference('other_tenant', $org->id)));
            self::assertEquals([$account, $group], TenantChain::of($account, $tree, isFresh: true)->tenants);

            $tree->put($account, $org);
            $pins->validate();
            $tree->put($account, $group);

            self::assertEquals([$account, $group], TenantChain::of($account, $tree)->tenants);
            self::assertEquals([$account, $group], $holder->chain($tree)->tenants);

            $tree->put($account, $org);

            self::assertEquals([$account, $org], $holder->refreshChain($tree)->tenants);

            $tree->put($account, $group);

            self::assertTrue(TenantChain::isWithin($account, $group));
        });
    }

    /**
     * Return four tenants: an account, the organisation above it, the group
     * above that, and a sibling of the account.
     *
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>
     */
    private static function tenants(): array
    {
        return \array_map(static fn (string $id): Reference => Reference::of(StubTenant::query()->create(['id' => $id, 'name' => $id])), ['account', 'org', 'group', 'sibling']);
    }

    /**
     * Return a tree with the account under the organisation under the group,
     * and a sibling of the account under the group.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $account
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $org
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $group
     * @return \Tests\Feature\Stubs\StubTenantTree
     */
    private static function tree(Reference $account, Reference $org, Reference $group): StubTenantTree
    {
        return (new StubTenantTree)->put($account, $org)->put($org, $group);
    }

    /**
     * Return the owner columns for the tenant, or the platform's for none.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return array{tenant_type: string|null, tenant_id: string|null}
     */
    private static function owner(?Reference $tenant): array
    {
        return ['tenant_type' => $tenant?->type, 'tenant_id' => $tenant?->id];
    }

    /**
     * Query every role, outside the tenant scope.
     *
     * @return \Illuminate\Database\Eloquent\Builder<\SineMacula\Laravel\Authorization\Models\Role>
     */
    private static function roles(): Builder
    {
        return Role::query()->withoutGlobalScope(TenantScope::class);
    }

    /**
     * Return the names the role query reads.
     *
     * @param  \Illuminate\Database\Eloquent\Builder<\SineMacula\Laravel\Authorization\Models\Role>  $query
     * @return list<string>
     */
    private static function names(Builder $query): array
    {
        /** @var list<string> */
        return $query->pluck('name')->all();
    }
}
