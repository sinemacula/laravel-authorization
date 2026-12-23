<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Database\CommonTables;
use SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException;
use SineMacula\Laravel\Authorization\Exceptions\TooManyPairsException;
use SineMacula\Laravel\Authorization\Exceptions\UnsupportedTenantTreeException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Resolvers\FlatTenantTree;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;
use SineMacula\Laravel\Authorization\Services\HeldActionQuery;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\HeldRoutes;
use SineMacula\Laravel\Authorization\Support\HeldScopes;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\SubjectTenant;
use SineMacula\Laravel\Authorization\Testing\FakeTenantTree;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Concerns\RefusesThePackage;
use Tests\Concerns\UsesAnAuthorizationConnection;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubMachine;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\Fixtures\TenantTrees\KeyedTenantTree;
use Tests\TestCase;

/**
 * Feature tests for the held action query, over a tree of two organisations,
 * the first with two accounts and a team below the first account.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(HeldActionQuery::class)]
#[CoversClass(HeldRoutes::class)]
#[CoversClass(HeldScopes::class)]
#[CoversClass(CommonTables::class)]
#[CoversClass(SubjectTenant::class)]
#[CoversClass(TooManyPairsException::class)]
#[CoversClass(UnsupportedTenantTreeException::class)]
final class HeldActionQueryTest extends TestCase
{
    use ActivatesBreakGlass, RefusesThePackage, UsesAnAuthorizationConnection;

    /** @var string The action asked about. */
    private const string ACTION = 'posts:create';

    /**
     * Provide the root and reach of a grant with the tenants whose subtree
     * holds it.
     *
     * @return iterable<string, array{string|null, bool, list<string>}>
     */
    public static function rootProvider(): iterable
    {
        yield 'the platform' => [null, true, ['org1', 'acct1', 'acct2', 'team1', 'org2']];
        yield 'an organisation and below' => ['org1', true, ['org1', 'acct1', 'acct2', 'team1']];
        yield 'an organisation alone' => ['org1', false, ['org1']];
        yield 'an account and below' => ['acct1', true, ['org1', 'acct1', 'team1']];
        yield 'an account alone' => ['acct1', false, ['org1', 'acct1']];
        yield 'a team' => ['team1', true, ['org1', 'acct1', 'team1']];
    }

    /**
     * A grant counts for a tenant when it is made in the subtree or reaches
     * into it from above, whichever way it gives the action.
     *
     * @param  string|null  $root
     * @param  bool  $isSubtree
     * @param  list<string>  $within
     * @return void
     */
    #[DataProvider('rootProvider')]
    public function testAGrantCountsWhereItIsMadeOrReaches(?string $root, bool $isSubtree, array $within): void
    {
        $this->tree();

        $tenant = $root === null ? null : self::tenant($root);

        self::grantee('direct')->givePermission(self::permission(), null, $tenant, $isSubtree);
        self::grantee('role')->assignRole(self::role(), null, $tenant, $isSubtree);
        self::grantee('policy')->attachPolicy(self::allowing(), null, $tenant, $isSubtree);

        foreach (['direct', 'role', 'policy'] as $key) {
            $pairs = [];

            foreach (['org1', 'acct1', 'acct2', 'team1', 'org2'] as $asked) {
                $pairs[$asked] = self::pair($key, $asked);
            }

            self::assertSame($within, \array_keys(\array_filter(self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any()))), $key);
        }
    }

    /**
     * A role held in one account and its policy attached in another never
     * combine, though both are below the organisation; in one account they do.
     *
     * @return void
     */
    public function testARouteMustHoldInOneTenantTogether(): void
    {
        $this->tree();

        $role = Role::create(['name' => 'author']);

        self::grantee('apart')->assignRole($role, null, self::tenant('acct2'));
        self::grantee('together')->assignRole($role, null, self::tenant('acct1'), false);

        $role->attachPolicy(self::allowing(), null, self::tenant('acct1'));

        self::assertSame(['apart' => false, 'together' => true], self::ask(['apart' => 'org1', 'together' => 'org1']));
    }

    /**
     * Under any application, a role held in one application and its policy
     * attached in another never combine.
     *
     * @return void
     */
    public function testARouteMustHoldInOneApplicationTogether(): void
    {
        $this->tree();

        $role = Role::create(['name' => 'author']);

        self::grantee('web')->assignRole($role, null, null, true, 'web');
        self::grantee('admin')->assignRole($role, null, null, true, 'admin');

        $role->attachPolicy(self::allowing(), null, null, true, 'admin');

        self::assertSame(['web' => false, 'admin' => true], self::ask(['web' => 'org1', 'admin' => 'org1']));
    }

    /**
     * The selector says which application's grants count.
     *
     * @return void
     */
    public function testTheApplicationSelectorLimitsTheGrants(): void
    {
        $this->tree();

        self::grantee('user')->givePermission(self::permission(), null, null, true, 'admin');

        $ask = static fn (ApplicationSelector $application): array => self::held()->anyWithin([self::pair('user', 'org1')], [self::ACTION], $application);

        self::assertSame([[true], [true], [false], [false]], [
            $ask(ApplicationSelector::any()),
            $ask(ApplicationSelector::named('admin')),
            $ask(ApplicationSelector::named('web')),
            $ask(ApplicationSelector::none()),
        ]);
    }

    /**
     * Any one of the actions is enough, a held pattern covers an action, and an
     * asked action is literal.
     *
     * @return void
     */
    public function testActionsAreLiteralAndHeldNamesArePatterns(): void
    {
        $this->tree();

        self::grantee('user')->givePermission(Permission::create(['name' => 'posts:*']));
        self::grantee('exact')->givePermission(self::permission());

        $ask = static fn (string $key, string ...$actions): array => self::held()->anyWithin([self::pair($key, 'org1')], \array_values($actions), ApplicationSelector::any());

        self::assertSame([true], $ask('user', 'users:read', self::ACTION));
        self::assertSame([false], $ask('user', 'users:read'));
        self::assertSame([false], $ask('exact', 'posts:*'));
        self::assertSame([false], $ask('exact', 'POSTS:create'));
    }

    /**
     * A role gives what the roles above it carry, only while the hierarchy is
     * enabled.
     *
     * @return void
     */
    public function testARoleGivesWhatTheRolesAboveItCarry(): void
    {
        $this->tree();

        $middle = Role::create(['name' => 'middle', 'parent_id' => self::role()->id]);

        self::grantee('user')->assignRole(Role::create(['name' => 'lowest', 'parent_id' => $middle->id]), null, self::tenant('acct1'));

        config()->set('authorization.hierarchy.enabled', true);

        self::assertSame(['user' => true], self::ask(['user' => 'org1']));

        config()->set('authorization.hierarchy.enabled', false);

        self::assertSame(['user' => false], self::ask(['user' => 'org1']));
    }

    /**
     * A stored role cycle through a role the tenant does not see leaves what
     * the role granted carries itself, as a check reads it.
     *
     * @return void
     */
    public function testAHiddenCycleKeepsWhatTheRoleGrantedCarries(): void
    {
        $this->tree();

        config()->set('authorization.hierarchy.enabled', true);

        $role   = self::role();
        $hidden = Role::create(['name' => 'hidden', 'parent_id' => $role->id]);

        self::grantee('user')->assignRole($role, null, self::tenant('acct1'));

        DB::table('roles')->where('id', $hidden->id)->update(['tenant_type' => 'tenant', 'tenant_id' => 'acct2']);
        DB::table('roles')->where('id', $role->id)->update(['parent_id' => $hidden->id]);

        self::assertSame(['user' => true], self::ask(['user' => 'acct1']));
    }

    /**
     * A grant naming a tenant without a type is not read as the platform's, and
     * a tenant without a type or a key is refused.
     *
     * @return void
     */
    public function testATenantWithoutATypeIsNotThePlatform(): void
    {
        $this->tree();

        self::grantee('user')->givePermission(self::permission(), null, self::tenant('acct1'));

        DB::table('authorizable_permissions')->update(['tenant_type' => '']);

        self::assertSame(['user' => false], self::ask(['user' => 'org1']));

        $this->expectException(\InvalidArgumentException::class);

        self::pair('user', '');
    }

    /**
     * A policy counts by an allow statement covering the action, whatever its
     * conditions and whatever another statement denies; a policy that only
     * denies does not count.
     *
     * @return void
     */
    public function testAPolicyCountsByItsAllowStatements(): void
    {
        $this->tree();

        $allow = ['effect' => 'allow', 'actions' => ['posts:*'], 'resources' => ['posts/1'], 'conditions' => ['eq' => ['subject.id' => 'nobody']]];
        $deny  = ['effect' => 'deny', 'actions' => [self::ACTION]];

        self::grantee('conditional')->attachPolicy(self::policy([$allow, $deny]));
        self::grantee('exclusive')->attachPolicy(self::policy([['effect' => 'allow', 'not_actions' => ['users:*']]]));
        self::grantee('denied')->attachPolicy(self::policy([$deny]));

        self::assertSame(
            ['conditional' => true, 'exclusive' => true, 'denied' => false],
            self::ask(['conditional' => 'org1', 'exclusive' => 'org1', 'denied' => 'org1']),
        );
    }

    /**
     * A policy that cannot be read throws, unless a permission already answers
     * every pair it could change.
     *
     * @return void
     */
    public function testAnUnreadablePolicyThrowsUnlessAPermissionAnswers(): void
    {
        $this->tree();

        $policy = self::allowing();

        self::grantee('user')->attachPolicy($policy);

        DB::table('policies')->where('id', $policy->id)->update(['document' => '{"statements":"none"}']);

        try {
            self::ask(['user' => 'org1']);

            self::fail('The unreadable policy was not refused.');
        } catch (InvalidPolicyDocumentException) {
            StubGrantee::query()->findOrFail('user')->givePermission(self::permission());
        }

        self::assertSame(['user' => true], self::ask(['user' => 'org1']));
    }

    /**
     * An identity's grants count for its principals of the same kind, a sibling
     * principal's never do, and a person's never reach a machine.
     *
     * @return void
     */
    public function testAnIdentityGrantsToItsPrincipals(): void
    {
        $this->tree();

        $identity  = self::grantee('identity');
        $principal = self::grantee('principal');

        self::grantee('sibling')->givePermission(self::permission());

        $machine = StubMachine::create(['id' => 'machine']);
        $pairs   = [
            'person'  => new SubjectTenant(new Subject($principal, $identity), self::tenant('org1')),
            'machine' => new SubjectTenant(new Subject($machine, $identity), self::tenant('org1')),
        ];

        self::assertSame(['person' => false, 'machine' => false], self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any()));

        $identity->assignRole(self::role(), null, self::tenant('acct1'));

        self::assertSame(['person' => true, 'machine' => false], self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any()));
    }

    /**
     * A live activation counts for the principal it names, and for no principal
     * through its identity, no machine, and nobody once it has ended, expired
     * or break-glass is off.
     *
     * @return void
     */
    public function testALiveActivationCounts(): void
    {
        $this->tree();

        $role    = self::emergencyRole(self::ACTION);
        $machine = StubMachine::create(['id' => 'machine']);

        self::activate(self::grantee('live'), $role, ['tenant_type' => 'tenant', 'tenant_id' => 'acct1']);
        self::activate(self::grantee('ended'), $role, ['ended_at' => Carbon::now()->subMinute()]);
        self::activate(self::grantee('expired'), $role, ['expires_at' => Carbon::now()->subMinute()]);
        self::activate(self::grantee('identity'), $role);
        self::activate($machine, $role);

        $pairs = [
            'live'      => self::pair('live', 'org1'),
            'elsewhere' => self::pair('live', 'org2'),
            'ended'     => self::pair('ended', 'org1'),
            'expired'   => self::pair('expired', 'org1'),
            'identity'  => new SubjectTenant(new Subject(self::grantee('principal'), StubGrantee::query()->findOrFail('identity')), self::tenant('org1')),
            'machine'   => new SubjectTenant(new Subject($machine), self::tenant('org1')),
        ];

        self::assertSame(['live'], \array_keys(\array_filter(self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any()))));

        self::switchBreakGlass(false);

        self::assertSame([], \array_filter(self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any())));
    }

    /**
     * An expired grant, or an expired link of a permission to a role, gives
     * nothing.
     *
     * @return void
     */
    public function testExpiredGrantsDoNotCount(): void
    {
        $this->tree();

        self::grantee('grant')->givePermission(self::permission(), Carbon::now()->addHour());
        self::grantee('link')->assignRole(self::role());

        DB::table('role_permissions')->update(['expires_at' => Carbon::now('UTC')->addHour()]);

        self::assertSame(['grant' => true, 'link' => true], self::ask(['grant' => 'org1', 'link' => 'org1']));

        Carbon::setTestNow(Carbon::now()->addHours(2));

        self::assertSame(['grant' => false, 'link' => false], self::ask(['grant' => 'org1', 'link' => 'org1']));
    }

    /**
     * The shipped flat tree and the in-memory test tree both answer.
     *
     * @return void
     */
    public function testTheShippedTreesAnswer(): void
    {
        self::grantee('user')->givePermission(self::permission(), null, self::tenant('acct1'));

        $this->app?->instance(TenantTree::class, new FlatTenantTree);

        self::assertSame([false, true], self::held()->anyWithin([self::pair('user', 'org1'), self::pair('user', 'acct1')], [self::ACTION], ApplicationSelector::any()));

        $this->app?->instance(TenantTree::class, FakeTenantTree::of([[self::tenant('org1'), null], [self::tenant('acct1'), self::tenant('org1')]]));

        self::assertSame([true, true], self::held()->anyWithin([self::pair('user', 'org1'), self::pair('user', 'acct1')], [self::ACTION], ApplicationSelector::any()));
    }

    /**
     * A tree that cannot answer in bulk, or answers on another connection, is
     * refused.
     *
     * @return void
     */
    public function testATreeThatCannotAnswerInBulkIsRefused(): void
    {
        self::grantee('user');

        $this->app?->instance(TenantTree::class, new KeyedTenantTree(KeyedTenantTree::NUMBERED));

        try {
            self::ask(['user' => 'org1']);

            self::fail('The tree was not refused.');
        } catch (UnsupportedTenantTreeException $exception) {
            self::assertStringContainsString(KeyedTenantTree::class, $exception->getMessage());
        }

        $this->useAnAuthorizationConnection();
        $this->app?->instance(TenantTree::class, new ClosureTenantTree);

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('The tenant tree\'s ancestors is not a query on the package\'s connection.');

        self::ask(['user' => 'org1']);
    }

    /**
     * The most pairs a call takes are answered, by their keys, and one more is
     * refused.
     *
     * @return void
     */
    public function testThePairsAreLimited(): void
    {
        $this->tree();

        self::grantee('user')->givePermission(self::permission(), null, self::tenant('acct1'));

        $identity = self::grantee('identity');
        $subject  = new Subject(StubGrantee::query()->findOrFail('user'), $identity);
        $pairs    = \array_fill(5, HeldActionQuery::MAX_PAIRS, new SubjectTenant($subject, self::tenant('org1')));

        self::assertSame(\array_fill(5, HeldActionQuery::MAX_PAIRS, true), self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any()));

        $this->expectException(TooManyPairsException::class);
        $this->expectExceptionMessage('A held action query takes at most 250 pairs, not 251.');

        self::held()->anyWithin([...$pairs, self::pair('user', 'org1')], [self::ACTION], ApplicationSelector::any());
    }

    /**
     * No pairs give no answers, and no actions are held by nobody, without a
     * query.
     *
     * @return void
     */
    public function testNothingAskedReadsNothing(): void
    {
        $this->tree();

        self::grantee('user')->givePermission(self::permission());

        $pair = self::pair('user', 'org1');

        DB::enableQueryLog();

        self::assertSame([], self::held()->anyWithin([], [self::ACTION], ApplicationSelector::any()));
        self::assertSame(['a' => false], self::held()->anyWithin(['a' => $pair], [], ApplicationSelector::any()));
        self::assertSame([], DB::getQueryLog());
    }

    /**
     * A subject whose grants cannot be read is refused, never answered no.
     *
     * @return void
     */
    public function testASubjectWithoutAKeyIsRefused(): void
    {
        $this->tree();

        foreach ([new StubGrantee, new \stdClass] as $subject) {
            try {
                self::held()->anyWithin([new SubjectTenant(new Subject($subject), self::tenant('org1'))], [self::ACTION], ApplicationSelector::any());

                self::fail('The subject was not refused.');
            } catch (InvalidGranteeException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    /**
     * The grants and the policy documents are read on the package's write
     * connection, so a replica that lags never hides one.
     *
     * @return void
     *
     * @throws \LogicException
     */
    public function testTheGrantsAreReadOnThePackagesWriteConnection(): void
    {
        $this->useAnAuthorizationConnection();

        $user = self::grantee('user');

        $user->attachPolicy(self::allowing(), null, self::tenant('org1'));

        self::authorizationConnection()->setReadPdo(static fn (): never => throw new \LogicException('The read connection was used.'));

        self::assertSame([true], self::held()->anyWithin([self::pair('user', 'org1')], [self::ACTION], ApplicationSelector::any()));
    }

    /**
     * Permissions and policies are read on a connection that prefixes its
     * tables.
     *
     * @return void
     */
    public function testAConnectionWithATablePrefixIsRead(): void
    {
        $this->useAnAuthorizationConnection('app_');

        $this->app?->instance(TenantTree::class, FakeTenantTree::of([[self::tenant('org1'), null], [self::tenant('acct1'), self::tenant('org1')]], 'authorization'));

        config()->set('authorization.hierarchy.enabled', true);

        self::grantee('permission')->assignRole(Role::create(['name' => 'lower', 'parent_id' => self::role()->id]), null, self::tenant('acct1'));
        self::grantee('policy')->attachPolicy(self::allowing(), null, self::tenant('acct1'));
        self::grantee('nobody');

        self::assertSame(
            ['permission' => true, 'policy' => true, 'nobody' => false],
            self::ask(['permission' => 'org1', 'policy' => 'org1', 'nobody' => 'org1']),
        );
    }

    /**
     * The query refuses while the package refuses, before it reads anything.
     *
     * @return void
     */
    public function testTheQueryRefusesOnceThePackageRefuses(): void
    {
        $this->refuseThePackage();

        $this->assertEachRefused(['anyWithin' => static fn () => self::held()->anyWithin([], [self::ACTION], ApplicationSelector::any())]);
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
     * Ask whether each grantee, by its key, holds the action within the tenant.
     *
     * @param  array<string, string>  $asked
     * @return array<array-key, bool>
     *
     * @throws \SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnsupportedTenantTreeException
     */
    private static function ask(array $asked): array
    {
        $pairs = [];

        foreach ($asked as $key => $tenant) {
            $pairs[$key] = self::pair($key, $tenant);
        }

        return self::held()->anyWithin($pairs, [self::ACTION], ApplicationSelector::any());
    }

    /**
     * Return the stored grantee, its own identity, paired with the tenant.
     *
     * @param  string  $key
     * @param  string  $tenant
     * @return \SineMacula\Laravel\Authorization\Support\SubjectTenant
     */
    private static function pair(string $key, string $tenant): SubjectTenant
    {
        return new SubjectTenant(new Subject(StubGrantee::query()->findOrFail($key)), self::tenant($tenant));
    }

    /**
     * Create a grantee.
     *
     * @param  string  $key
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function grantee(string $key): StubGrantee
    {
        return StubGrantee::create(['id' => $key]);
    }

    /**
     * Return the permission named as the action.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Permission
     */
    private static function permission(): Permission
    {
        return Permission::query()->firstOrCreate(['name' => self::ACTION]);
    }

    /**
     * Create a role carrying the action.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function role(): Role
    {
        $role = Role::create(['name' => 'editor']);

        $role->givePermission(self::permission());

        return $role;
    }

    /**
     * Create a policy allowing the action.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Policy
     */
    private static function allowing(): Policy
    {
        return self::policy([['effect' => 'allow', 'actions' => [self::ACTION]]]);
    }

    /**
     * Create a policy of the statements.
     *
     * @param  list<array<string, mixed>>  $statements
     * @return \SineMacula\Laravel\Authorization\Models\Policy
     */
    private static function policy(array $statements): Policy
    {
        return Policy::create(['name' => 'policy-' . Policy::query()->count(), 'document' => ['statements' => $statements]]);
    }

    /**
     * Return the reference to the fixture tenant with the key.
     *
     * @param  string  $id
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     */
    private static function tenant(string $id): Reference
    {
        return new Reference('tenant', $id);
    }

    /**
     * Return the held action query the container builds.
     *
     * @return \SineMacula\Laravel\Authorization\Services\HeldActionQuery
     */
    private static function held(): HeldActionQuery
    {
        /** @var \SineMacula\Laravel\Authorization\Services\HeldActionQuery */
        return app(HeldActionQuery::class);
    }
}
