<?php

declare(strict_types = 1);

namespace Tests\Feature\Administration;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\TestWith;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\AuthorityRows;
use SineMacula\Laravel\Authorization\Administration\DependencyPins;
use SineMacula\Laravel\Authorization\Administration\Narrowing;
use SineMacula\Laravel\Authorization\Administration\OperationChange;
use SineMacula\Laravel\Authorization\Administration\OperationConstraints;
use SineMacula\Laravel\Authorization\Administration\OperationGrantee;
use SineMacula\Laravel\Authorization\Administration\OperationResource;
use SineMacula\Laravel\Authorization\Administration\ProspectiveGrantee;
use SineMacula\Laravel\Authorization\Enums\DependencyPhase;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Evaluation\Decision;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResult;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Support\GrantLimits;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\PreviewsSubjects;
use Tests\Feature\Stubs\AbstractStubModel;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubMachine;
use Tests\Feature\Stubs\StubRequirementChecker;
use Tests\Feature\Stubs\StubTenant;
use Tests\TestCase;

/**
 * Feature tests for a role grant to a grantee that does not exist yet: it is
 * decided as one to a stored grantee holding nothing, and never written.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(ProspectiveGrantee::class)]
#[CoversClass(OperationResource::class)]
#[CoversClass(OperationConstraints::class)]
#[CoversClass(OperationGrantee::class)]
#[CoversClass(AuthorityRows::class)]
#[CoversClass(Narrowing::class)]
#[CoversClass(GrantLimits::class)]
final class ProspectiveGranteeTest extends TestCase
{
    use PreviewsSubjects;

    /**
     * The grant names what a grant to a stored grantee names, its type
     * included, but no key, and is proposed in the intended tenant.
     *
     * @return void
     */
    public function testTheGrantNamesNoKey(): void
    {
        $role   = self::role('editor', 5);
        $scope  = new GrantScope(new Reference('tenant', 'a'), 'admin', false);
        $expiry = now()->addDay();
        $stored = OperationResource::grant(PackagePermissions::ROLE_GRANT, self::user('user'), $role, $scope, $expiry);
        $new    = OperationResource::grantRoleToNewGrantee(StubGrantee::class, $role, $scope, $expiry);
        $named  = $stored->attributes();

        unset($named['grantee_id']);

        self::assertSame($named, $new->attributes());
        self::assertSame(PackagePermissions::ROLE_GRANT, $new->action);
        self::assertSame($scope->tenant, $new->tenant);
        self::assertSame(OperationResource::PROPOSED, $new->id);
        self::assertFalse($new->isNarrowing);
        self::assertEquals($stored->change?->expiresAt, $new->change?->expiresAt);
    }

    /**
     * The grantee is named by the morph type or the class, and by its morph
     * type either way, so a policy on the type cannot be missed; one longer
     * than a stored grant can hold is refused.
     *
     * @return void
     */
    public function testAClassIsNamedByItsMorphType(): void
    {
        $map = Relation::morphMap();

        try {
            Relation::morphMap(['member' => StubGrantee::class], false);

            self::assertSame('member', (new ProspectiveGrantee('member'))->type);
            self::assertSame('member', (new ProspectiveGrantee(StubGrantee::class))->type);

            $longest = \str_repeat('a', Reference::MAX_BYTES);

            Relation::morphMap([$longest => StubGrantee::class], false);

            self::assertSame($longest, (new ProspectiveGrantee(StubGrantee::class))->type);

            Relation::morphMap([$longest . 'a' => StubGrantee::class], false);

            $this->expectException(\InvalidArgumentException::class);

            new ProspectiveGrantee(StubGrantee::class);
        } finally {
            Relation::morphMap($map, false);
        }
    }

    /**
     * A type naming no model that can be created, or the role, names no
     * grantee.
     *
     * @param  string  $type
     * @return void
     */
    #[TestWith([''])]
    #[TestWith(['unknown'])]
    #[TestWith([\stdClass::class])]
    #[TestWith([Role::class])]
    #[TestWith([AbstractStubModel::class])]
    public function testATypeThatIsNoGranteeIsRefused(string $type): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new ProspectiveGrantee($type);
    }

    /**
     * Rank is weighed as for a stored grantee holding nothing: the role must be
     * junior to the actor, or peer-managed, and an unranked actor grants none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRankIsWeighedByTheRoleAlone(): void
    {
        $admin = self::administrator();
        $chief = Role::query()->where('name', 'chief')->firstOrFail();

        self::assertNull(self::reason($admin, self::role('junior', 9)));
        self::assertNull(self::reason($admin, self::role('unranked', null)));
        self::assertSame(DecisionReason::ADMINISTRATION_RANK, self::reason($admin, self::role('senior', 0)));
        self::assertSame(DecisionReason::ADMINISTRATION_RANK, self::reason($admin, $chief));

        config(['authorization.rank.peer_managed_roles' => [['name' => 'chief', 'guard' => null]]]);

        self::assertNull(self::reason($admin, $chief));

        $unranked = self::user('unranked');
        $unranked->givePermission(self::permission('authorization:*'));

        self::assertSame(DecisionReason::ADMINISTRATION_RANK, self::reason($unranked, self::role('lowest', null)));
    }

    /**
     * A type whose roles cannot be read is uncomparable while rank is enabled,
     * and a stored grantee that is gone still is.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUncomparableTypeIsRefused(): void
    {
        $actor   = ActingContext::for(self::administrator());
        $role    = self::role('junior', 9);
        $tenant  = OperationResource::grantRoleToNewGrantee(StubTenant::class, $role, GrantScope::platform());
        $missing = OperationResource::grant(PackagePermissions::ROLE_GRANT, new Reference(StubGrantee::class, 'gone'), $role, GrantScope::platform());

        self::assertSame(DecisionReason::ADMINISTRATION_RANK_UNCOMPARABLE, $actor->check($tenant)->reason);
        self::assertSame(DecisionReason::ADMINISTRATION_RANK_UNCOMPARABLE, $actor->check($missing)->reason);

        config(['authorization.rank.enabled' => false]);

        self::assertTrue($actor->check($tenant)->isAllowed());
    }

    /**
     * An actor without the right, or whose right does not cover the reach, and
     * a role carrying what the actor does not hold, are refused as for a stored
     * grantee.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRightItsReachAndTheRolesAuthorityAreWeighed(): void
    {
        $admin  = self::administrator();
        $local  = self::user('local');
        $tenant = new Reference('tenant', 'a');
        $junior = self::role('junior', 9);
        $wider  = self::role('wider', 9);

        $limited = self::user('limited');

        GrantService::instance()?->grantRole($limited, 'chief');

        $limited->givePermission(self::permission(PackagePermissions::ROLE_GRANT));
        $limited->givePermission(self::permission('posts:*'));

        foreach ([self::role('deputy', 1), self::role('granter', 2)] as $role) {
            GrantService::instance()?->grantRole($local, $role, tenant: $tenant, includeSubtree: false);
        }

        app(RoleService::class)->grantPermission(Role::query()->where('name', 'granter')->firstOrFail(), self::permission(PackagePermissions::ROLE_GRANT));
        app(RoleService::class)->grantPermission($junior, self::permission('posts:edit'));
        app(RoleService::class)->grantPermission($wider, self::permission('billing:edit'));

        self::assertNull(self::reason($admin, $junior));
        self::assertSame(DecisionReason::ADMINISTRATION_NOT_GRANTABLE, self::reason($limited, $wider));
        self::assertNull(self::reason($limited, $junior));
        self::assertNotNull(self::reason(self::user('nobody'), $junior));

        TenantScope::within($tenant, null, static function () use ($local, $tenant): void {
            self::assertNull(self::reason($local, self::role('empty', 9), new GrantScope($tenant, null, false)));
            self::assertSame(DecisionReason::ADMINISTRATION_SCOPE, self::reason($local, self::role('below', 9), new GrantScope($tenant)));
            self::assertSame(DecisionReason::TENANT_SCOPE, self::reason($local, self::role('elsewhere', 9), new GrantScope(new Reference('tenant', 'b'), null, false)));
        });
    }

    /**
     * The role's declared limits are weighed on the tenant and on the type.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRolesLimitsAreWeighed(): void
    {
        $admin = self::administrator();
        $role  = self::role('limited', 9);

        $role->forceFill(['placement' => GrantPlacement::TENANT, 'grantees' => GranteeKind::NON_MACHINE])->save();

        $scope   = new GrantScope(new Reference('tenant', 'a'));
        $machine = OperationResource::grantRoleToNewGrantee(StubMachine::class, $role, $scope);

        self::assertNull(self::reason($admin, $role, $scope));
        self::assertSame(DecisionReason::ADMINISTRATION_PLACEMENT, self::reason($admin, $role));
        self::assertSame(DecisionReason::ADMINISTRATION_GRANTEE, ActingContext::for($admin)->check($machine)->reason);
    }

    /**
     * A policy on the grantee's key has none to read: a deny that compares it
     * applies and an allow that does not, while an allow that passes for a
     * missing key holds, though not for the stored grantee.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPolicyOnTheGranteesKeyReadsItAsMissing(): void
    {
        $admin  = self::administrator();
        $role   = self::role('junior', 9);
        $check  = self::decideAtNode(...);
        $new    = OperationResource::grantRoleToNewGrantee(StubGrantee::class, $role, self::node());
        $stored = static fn (string $id): OperationResource => OperationResource::grant(PackagePermissions::ROLE_GRANT, self::user($id), $role, self::node());

        foreach (['comparing' => self::onKey('eq'), 'optional' => self::onKey('eq_if_exists'), 'missing' => self::onKey('null', true)] as $actor => $statement) {
            GrantService::instance()?->grantRole(self::user($actor), 'chief');
            self::attachStatements(self::user($actor), $actor, [['effect' => 'allow', ...$statement]]);
        }

        self::attachStatements($admin, 'denying', [['effect' => 'deny', ...self::onKey('eq')]]);

        self::assertSame(DecisionReason::EXPLICIT_DENY, $check('admin', $new)->reason);
        self::assertTrue($check('admin', $stored('other'))->isAllowed());
        self::assertFalse($check('comparing', $new)->isAllowed());
        self::assertTrue($check('comparing', $stored('someone'))->isAllowed());
        self::assertTrue($check('optional', $new)->isAllowed());
        self::assertFalse($check('optional', $stored('other'))->isAllowed());
        self::assertTrue($check('missing', $new)->isAllowed());
        self::assertFalse($check('missing', $stored('other'))->isAllowed());
    }

    /**
     * A requirement the right carries is reported as a step-up until it is met.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnmetRequirementIsAStepUp(): void
    {
        $user = self::user('user');

        GrantService::instance()?->grantRole($user, self::role('chief', 1));
        self::attachStatements($user, 'granting', [self::requiring(PackagePermissions::ROLE_GRANT)]);

        $proposed = OperationResource::grantRoleToNewGrantee(StubGrantee::class, self::role('junior', 9), GrantScope::platform());
        $stored   = OperationResource::grant(PackagePermissions::ROLE_GRANT, self::user('newcomer'), Role::query()->where('name', 'junior')->firstOrFail(), GrantScope::platform());
        $manager  = $this->signIn($user, checker: new StubRequirementChecker(RequirementResult::unmet(['multifactor'])));
        $unmet    = $manager->check(PackagePermissions::ROLE_GRANT, $proposed);

        self::assertSame(DecisionReason::INSUFFICIENT_AUTHENTICATION, $unmet->reason);
        self::assertNotSame([], $unmet->requirements);
        self::assertEquals($manager->check(PackagePermissions::ROLE_GRANT, $stored)->requirements, $unmet->requirements);

        $met = $this->signIn($user, checker: new StubRequirementChecker(RequirementResult::met(new \DateTimeImmutable('+1 hour'))));

        self::assertTrue($met->check(PackagePermissions::ROLE_GRANT, $proposed)->isAllowed());
    }

    /**
     * Nothing is written for it, it narrows nothing, is never the actor or a
     * role, and is refused before a write would lock it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testItIsOnlyEverChecked(): void
    {
        $admin    = self::administrator();
        $role     = self::role('junior', 9);
        $proposed = OperationResource::grantRoleToNewGrantee(StubGrantee::class, $role, GrantScope::platform());
        $grants   = DB::table('authorizable_roles')->count();

        self::assertNotNull($proposed->change);
        self::assertTrue(ActingContext::for($admin)->check($proposed)->isAllowed());
        self::assertSame($grants, DB::table('authorizable_roles')->count());
        self::assertTrue(OperationGrantee::isSubject($proposed));
        self::assertFalse(Narrowing::isShortening(PackagePermissions::ROLE_GRANT, $proposed->change));
        self::assertFalse(Narrowing::isShortening(PackagePermissions::BOUNDARY_SET, new OperationChange($proposed->change->grantee, new Policy, GrantScope::platform())));

        $rows = AuthorityRows::in(new DependencyPins(new Operation('op', Reference::of($admin), CarbonImmutable::now('UTC'), false)), DependencyPhase::TARGET);

        $this->expectException(\LogicException::class);

        $rows->change($proposed);
    }

    /**
     * Return why the grant to a new grantee is refused, or null when it is
     * allowed, having checked that a stored grantee holding nothing gets the
     * same decision.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $actor
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope|null  $scope
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null
     *
     * @throws \Throwable
     */
    private static function reason(StubGrantee $actor, Role $role, ?GrantScope $scope = null): ?DecisionReason
    {
        $scope ??= GrantScope::platform();
        $check = static fn (OperationResource $operation): Decision => ActingContext::for($actor)->check($operation);

        $stored = $check(OperationResource::grant(PackagePermissions::ROLE_GRANT, self::user('newcomer'), $role, $scope));
        $new    = $check(OperationResource::grantRoleToNewGrantee(StubGrantee::class, $role, $scope));

        self::assertSame($stored->isAllowed(), $new->isAllowed());
        self::assertSame($stored->stage, $new->stage);
        self::assertEquals($stored->trace, $new->trace);
        self::assertSame($stored->reason, $new->reason);

        return $new->reason;
    }

    /**
     * Decide the operation as the identity with the id, from the tenant of
     * `node()`.
     *
     * @param  string  $actor
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $operation
     * @return \SineMacula\Laravel\Authorization\Evaluation\Decision
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\AuthorizationException
     */
    private static function decideAtNode(string $actor, OperationResource $operation): Decision
    {
        $context = ActingContext::for(self::user($actor));

        return TenantScope::within(self::node()->tenant, null, static fn (): Decision => $context->check($operation));
    }

    /**
     * Return the scope of one tenant's node.
     *
     * @return \SineMacula\Laravel\Authorization\Support\GrantScope
     */
    private static function node(): GrantScope
    {
        return new GrantScope(new Reference('tenant', 'a'), null, false);
    }

    /**
     * Return a statement's action, a role grant, and its condition, comparing
     * the grantee's key by the operator.
     *
     * @param  string  $operator
     * @param  bool|string  $value
     * @return array{actions: list<string>, conditions: array<string, array<string, bool|string>>}
     */
    private static function onKey(string $operator, bool|string $value = 'someone'): array
    {
        return ['actions' => [PackagePermissions::ROLE_GRANT], 'conditions' => [$operator => ['resource.grantee_id' => $value]]];
    }

    /**
     * Return an administrator of rank 1, allowed `authorization:*` and
     * `posts:*` at the platform.
     *
     * @return \Tests\Feature\Stubs\StubGrantee
     *
     * @throws \Throwable
     */
    private static function administrator(): StubGrantee
    {
        $admin = self::user('admin');

        GrantService::instance()?->grantRole($admin, self::role('chief', 1));

        $admin->givePermission(self::permission('authorization:*'));
        $admin->givePermission(self::permission('posts:*'));

        return $admin;
    }

    /**
     * Return a new role of the name and rank.
     *
     * @param  string  $name
     * @param  int|null  $rank
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function role(string $name, ?int $rank): Role
    {
        return Role::query()->create(['name' => $name, 'rank' => $rank]);
    }

    /**
     * Return the identity with the id, created on first use.
     *
     * @param  string  $id
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function user(string $id): StubGrantee
    {
        return StubGrantee::query()->firstOrCreate(['id' => $id]);
    }
}
