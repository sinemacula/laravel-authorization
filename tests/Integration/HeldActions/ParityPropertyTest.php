<?php

declare(strict_types = 1);

namespace Tests\Integration\HeldActions;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;
use SineMacula\Laravel\Authorization\Reviews\Support\ActionStatements;
use SineMacula\Laravel\Authorization\Services\HeldActionQuery;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;
use SineMacula\Laravel\Authorization\Support\HeldPermissions;
use SineMacula\Laravel\Authorization\Support\HeldRoutes;
use SineMacula\Laravel\Authorization\Support\HeldScopes;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\SubjectTenant;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\Fixtures\TenantTrees\ParentTenantTree;
use Tests\TestCase;

/**
 * Property test of the held action query against the package's own resolution:
 * over random grants, a subject holds an action within a tenant exactly when
 * the permissions or allow statements a check resolves for it, or for its
 * identity, give the action in some tenant of the subtree.
 *
 * The rows are written past the services, so they include what the services
 * refuse: grants of roles their tenant does not see, and rows naming half a
 * tenant.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(HeldActionQuery::class)]
#[CoversClass(HeldRoutes::class)]
#[CoversClass(HeldScopes::class)]
final class ParityPropertyTest extends TestCase
{
    use ActivatesBreakGlass;

    /** @var array<string, string|null> Each tenant and its parent. */
    private const array TREE = ['root' => null, 'left' => 'root', 'right' => 'root', 'leaf' => 'left', 'twig' => 'left', 'other' => null];

    /** @var string The action asked about. */
    private const string ACTION = 'posts:create';

    /**
     * Provide a seed for each scenario, half of them with the hierarchy on.
     *
     * @return iterable<string, array{int}>
     */
    public static function seedProvider(): iterable
    {
        for ($seed = 1; $seed <= 40; $seed++) {
            yield "seed {$seed}" => [$seed];
        }
    }

    /**
     * Every pair is answered as the resolution answers it, tenant by tenant.
     *
     * @param  int  $seed
     * @return void
     */
    #[DataProvider('seedProvider')]
    public function testTheAnswerIsTheResolutionsInSomeTenantOfTheSubtree(int $seed): void
    {
        \mt_srand($seed);

        config()->set('authorization.hierarchy.enabled', $seed % 2 === 0);

        $this->app?->instance(TenantTree::class, $seed % 3 === 0 ? new ParentTenantTree : new ClosureTenantTree);

        foreach (self::TREE as $tenant => $parent) {
            ClosureTenantTree::add(new Reference('tenant', $tenant), $parent === null ? null : new Reference('tenant', $parent));
        }

        $this->scenario();

        $selector = [ApplicationSelector::any(), ApplicationSelector::none(), ApplicationSelector::named('admin')][$seed % 3];
        $pairs    = [];
        $expected = [];

        foreach (['one', 'two'] as $key) {
            foreach (\array_keys(self::TREE) as $tenant) {
                $subject = new Subject(StubGrantee::query()->findOrFail($key), StubGrantee::query()->findOrFail('identity'));

                $pairs["{$key} in {$tenant}"]    = new SubjectTenant($subject, new Reference('tenant', $tenant));
                $expected["{$key} in {$tenant}"] = self::isHeldWithin($key, $tenant, $selector);
            }
        }

        self::assertSame($expected, app(HeldActionQuery::class)->anyWithin($pairs, [self::ACTION], $selector));
    }

    /**
     * Write a few roles, permissions, policies and grants at random.
     *
     * @return void
     */
    private function scenario(): void
    {
        $roles       = self::roles();
        $permissions = \array_map(
            static fn (string $name): string => self::insert('permissions', ['name' => $name, ...self::tenant()]),
            [self::ACTION, 'posts:*', 'posts:read'],
        );
        $policies = \array_map(self::policy(...), [
            ['effect' => 'allow', 'actions' => ['posts:*'], 'conditions' => ['eq' => ['subject.id' => 'nobody']]],
            ['effect' => 'deny', 'actions' => [self::ACTION]],
            ['effect' => 'allow', 'not_actions' => ['posts:create']],
        ]);

        self::attach($roles, $permissions, $policies);

        foreach (['one', 'two', 'identity'] as $key) {
            StubGrantee::create(['id' => $key]);

            $grantee = ['authorizable_type' => (new StubGrantee)->getMorphClass(), 'authorizable_id' => $key];

            self::insert('authorizable_roles', ['role_id' => self::pick($roles), ...$grantee, ...self::scope()], false);

            match (\mt_rand(0, 3)) {
                0       => self::insert('authorizable_permissions', ['permission_id' => self::pick($permissions), ...$grantee, ...self::scope()], false),
                1       => self::insert('authorizable_policies', ['policy_id' => self::pick($policies), ...$grantee, ...self::scope()], false),
                2       => self::activateFor($key, self::pick($roles)),
                default => null,
            };
        }
    }

    /**
     * Write four roles, each below a random one before it or none, and return
     * their keys.
     *
     * @return non-empty-list<string>
     */
    private static function roles(): array
    {
        $roles = [self::insert('roles', ['name' => 'role-0', ...self::tenant()])];

        for ($index = 1; $index < 4; $index++) {
            $roles[] = self::insert('roles', ['name' => "role-{$index}", 'parent_id' => self::pick([null, ...$roles]), ...self::tenant()]);
        }

        return $roles;
    }

    /**
     * Give some of the roles a permission, and some a policy.
     *
     * @param  non-empty-list<string>  $roles
     * @param  non-empty-list<string>  $permissions
     * @param  non-empty-list<string>  $policies
     * @return void
     */
    private static function attach(array $roles, array $permissions, array $policies): void
    {
        $type = (new Role)->getMorphClass();

        foreach ($roles as $role) {
            if (\mt_rand(0, 2) !== 0) {
                DB::table('role_permissions')->insert(['role_id' => $role, 'permission_id' => self::pick($permissions), 'expires_at' => self::expiry()]);
            }

            if (\mt_rand(0, 2) === 0) {
                continue;
            }

            self::insert('authorizable_policies', ['policy_id' => self::pick($policies), 'authorizable_type' => $type, 'authorizable_id' => $role, ...self::scope()], false);
        }
    }

    /**
     * Write a policy of the statement and return its key.
     *
     * @param  array<string, mixed>  $statement
     * @return string
     */
    private static function policy(array $statement): string
    {
        return self::insert('policies', ['name' => Str::random(12), 'document' => \json_encode(['statements' => [$statement]]), ...self::tenant()]);
    }

    /**
     * Activate the role for the grantee in a random scope.
     *
     * @param  string  $key
     * @param  string  $role
     * @return void
     */
    private static function activateFor(string $key, string $role): void
    {
        self::activate(
            new Reference((new StubGrantee)->getMorphClass(), $key),
            Role::query()->withoutGlobalScopes()->findOrFail($role),
            [...self::scope(), 'expires_at' => Carbon::now()->addMinutes(30)],
        );
    }

    /**
     * Determine whether the resolution gives the grantee, or its identity, the
     * action in any tenant of the subtree, in one application of the selection.
     *
     * @param  string  $key
     * @param  string  $tenant
     * @param  \SineMacula\Laravel\Authorization\Reviews\ApplicationSelector  $selector
     * @return bool
     */
    private static function isHeldWithin(string $key, string $tenant, ApplicationSelector $selector): bool
    {
        $tree         = new ClosureTenantTree;
        $applications = $selector->isAny ? [null, 'admin', 'web'] : [$selector->application];
        $sites        = \array_filter(\array_keys(self::TREE), static fn (string $site): bool => $tree->isWithin(new Reference('tenant', $site), new Reference('tenant', $tenant)));

        foreach ($sites as $site) {
            foreach ($applications as $application) {
                $scope = AuthorizationScope::tenant(new Reference('tenant', $site), $application);

                if ($scope->within(static fn (): bool => self::isHeldHere($key, false) || self::isHeldHere('identity', true))) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Determine whether the grantee's resolved permissions or policies give the
     * action in the scope in place.
     *
     * @param  string  $key
     * @param  bool  $isIdentity
     * @return bool
     */
    private static function isHeldHere(string $key, bool $isIdentity): bool
    {
        $grantee = StubGrantee::query()->findOrFail($key);

        if ($isIdentity) {
            BreakGlassActivations::markIdentity($grantee);
        }

        if (HeldPermissions::match($grantee->getPermissions(), self::ACTION) !== null) {
            return true;
        }

        foreach ($grantee->getPolicies() as $policy) {
            if (ActionStatements::allowsAny($policy, [self::ACTION])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Insert the row with a new key, when the table has one, and return it.
     *
     * @param  string  $table
     * @param  array<string, mixed>  $row
     * @param  bool  $isKeyed
     * @return string
     */
    private static function insert(string $table, array $row, bool $isKeyed = true): string
    {
        $key = (string) Str::uuid();

        DB::table($table)->insert([...$row, ...($isKeyed ? ['id' => $key] : []), 'created_at' => Carbon::now(), 'updated_at' => Carbon::now()]);

        return $key;
    }

    /**
     * Return a random owner: usually the platform, sometimes a tenant, rarely
     * half of one.
     *
     * @return array{tenant_type: string|null, tenant_id: string|null}
     */
    private static function tenant(): array
    {
        $tenant = \mt_rand(0, 2) !== 0 ? null : self::pick(\array_keys(self::TREE));

        return ['tenant_type' => $tenant === null && \mt_rand(0, 19) !== 0 ? null : 'tenant', 'tenant_id' => $tenant];
    }

    /**
     * Return a random scope of a grant row.
     *
     * @return array<string, bool|string|null>
     */
    private static function scope(): array
    {
        return [...self::tenant(), 'include_subtree' => \mt_rand(0, 2) !== 0, 'application' => self::pick([null, null, 'admin', 'web']), 'expires_at' => self::expiry()];
    }

    /**
     * Return no expiry, or, one time in eight, one that has passed.
     *
     * @return string|null
     */
    private static function expiry(): ?string
    {
        return \mt_rand(0, 7) === 0 ? Carbon::now('UTC')->subHour()->toDateTimeString() : null;
    }

    /**
     * Return one of the values at random.
     *
     * @template TValue
     *
     * @param  non-empty-list<TValue>  $values
     * @return TValue
     */
    private static function pick(array $values): mixed
    {
        return $values[\mt_rand(0, \count($values) - 1)];
    }
}
