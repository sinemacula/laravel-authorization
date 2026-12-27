<?php

declare(strict_types = 1);

namespace Tests\Feature\Administration;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\OperationChange;
use SineMacula\Laravel\Authorization\Administration\OperationResource;
use SineMacula\Laravel\Authorization\Administration\PeerAdministration;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for `PeerAdministration`, the roles whose holders may grant and
 * revoke them at their own rank.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PeerAdministration::class)]
final class PeerAdministrationTest extends TestCase
{
    use ActivatesBreakGlass, StoresDeclaredRoles;

    /**
     * List the platform `owner` role, with no guard, as peer-managed.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        config(['authorization.rank.peer_managed_roles' => [['name' => 'owner', 'guard' => null]]]);
    }

    /**
     * A holder of a listed platform role may grant it and revoke it at its own
     * rank, in the grant's tenant.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAHolderManagesTheRole(): void
    {
        $owner  = self::role('owner');
        $tenant = new Reference('tenant', 'a');
        $actor  = self::user('actor');

        GrantService::instance()?->grantRole($actor, $owner, tenant: $tenant);

        self::assertTrue(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owner, new GrantScope($tenant)));
        self::assertTrue(self::isPeerManaged(PackagePermissions::ROLE_REVOKE, $actor, $owner, new GrantScope($tenant)));
    }

    /**
     * A role listed by its key qualifies whatever it is named, and no role
     * without that key does.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARoleListedByItsKeyQualifies(): void
    {
        config(['authorization.rank.peer_managed_roles' => ['platform.owner']]);

        $owner = self::declaredRole('platform.owner', 'renamed', ['rank' => 1]);
        $other = self::role('platform.owner');
        $actor = self::holder('actor', $owner);

        GrantService::instance()?->grantRole($actor, $other);

        self::assertTrue(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owner));
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $other));
    }

    /**
     * Nothing qualifies while no role is listed.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNoRoleQualifiesByDefault(): void
    {
        config(['authorization.rank.peer_managed_roles' => []]);

        $owner = self::role('owner');
        $actor = self::holder('actor', $owner);

        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owner));
    }

    /**
     * Only a grant or revocation of the role qualifies, never another
     * operation, nor one naming no role.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyARoleGrantOrRevocationQualifies(): void
    {
        $owner = self::role('owner');
        $actor = self::holder('actor', $owner);

        self::assertFalse(self::isPeerManaged(PackagePermissions::BREAK_GLASS_GRANT, $actor, $owner));
        self::assertFalse(self::isPeerManaged(PackagePermissions::PERMISSION_GRANT, $actor, Permission::query()->create(['name' => 'posts:edit'])));

        [$operation] = self::operation(PackagePermissions::ROLE_REVOKE, $actor, $owner);
        $unnamed     = new OperationChange(Reference::of(self::user('grantee')), null, GrantScope::platform());

        self::assertFalse(PeerAdministration::isPeerManaged($operation, $unnamed, new Subject($actor, $actor)));
    }

    /**
     * An actor of the same rank that does not hold the role itself, or holds it
     * only in another tenant or application, does not qualify.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheActorMustHoldTheRoleWhereTheGrantHolds(): void
    {
        $owner  = self::role('owner');
        $tenant = new Reference('tenant', 'a');
        $peer   = self::holder('peer', self::role('co-owner'));
        $local  = self::user('local');
        $app    = self::user('app');

        GrantService::instance()?->grantRole($local, $owner, tenant: new Reference('tenant', 'b'));
        GrantService::instance()?->grantRole($app, $owner, application: 'billing');

        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $peer, $owner));
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $local, $owner, new GrantScope($tenant)));
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $app, $owner, new GrantScope(null, 'admin')));
        self::assertTrue(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $app, $owner, new GrantScope(null, 'billing')));
    }

    /**
     * An actor holds the role through its principal or through the identity
     * granting to it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRoleIsHeldThroughThePrincipalOrTheIdentity(): void
    {
        $owner     = self::role('owner');
        $identity  = self::holder('identity', $owner);
        $principal = self::user('principal');
        [$grant]   = self::operation(PackagePermissions::ROLE_GRANT, $principal, $owner);

        self::assertNotNull($grant->change);
        self::assertTrue(PeerAdministration::isPeerManaged($grant, $grant->change, new Subject($principal, $identity)));
        self::assertTrue(PeerAdministration::isPeerManaged($grant, $grant->change, new Subject(new \stdClass, $identity)));
        self::assertFalse(PeerAdministration::isPeerManaged($grant, $grant->change, new Subject($principal, $principal)));
        self::assertTrue(PeerAdministration::isPeerManaged($grant, $grant->change, new Subject($identity, $principal)));
    }

    /**
     * Holding the role through a break-glass activation alone never qualifies.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testABreakGlassActivationNeverQualifies(): void
    {
        self::switchBreakGlass(true, ['roles' => ['owner' => []]]);

        $owner = self::role('owner');
        $actor = self::user('actor');

        self::activate($actor, $owner);

        self::assertTrue($actor->roles()->whereKey($owner->getKey())->exists());
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owner));
    }

    /**
     * A role a tenant owns under a listed name never qualifies, nor does a
     * listed name under another guard, nor one differing only in case or
     * trailing space.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyAPlatformRoleOfTheListedNameAndGuardQualifies(): void
    {
        $tenant = new Reference('tenant', 'a');
        $owned  = Role::query()->create(['name' => 'owner', 'rank' => 1, 'tenant_type' => 'tenant', 'tenant_id' => 'a']);
        $web    = Role::query()->create(['name' => 'owner', 'rank' => 1, 'guard' => 'web']);
        $actor  = self::user('actor');

        GrantService::instance()?->grantRole($actor, $owned, tenant: $tenant);
        GrantService::instance()?->grantRole($actor, $web, tenant: $tenant);

        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owned, new GrantScope($tenant)));
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $web, new GrantScope($tenant)));

        config(['authorization.rank.peer_managed_roles' => [['name' => 'owner', 'guard' => 'web']]]);

        self::assertTrue(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $web, new GrantScope($tenant)));
        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $owned, new GrantScope($tenant)));

        config(['authorization.rank.peer_managed_roles' => [['name' => 'OWNER', 'guard' => 'web'], ['name' => 'owner ', 'guard' => 'web']]]);

        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $web, new GrantScope($tenant)));
    }

    /**
     * The role is judged as stored: a model in hand renamed to a listed name
     * does not qualify.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRoleIsJudgedAsStored(): void
    {
        $other = self::role('member');
        $actor = self::holder('actor', $other);

        $other->name = 'owner';

        self::assertFalse(self::isPeerManaged(PackagePermissions::ROLE_GRANT, $actor, $other));
    }

    /**
     * Determine whether the operation of the action, by the actor, on the
     * target for a new grantee, in the scope, is peer-managed.
     *
     * @param  string  $action
     * @param  \Tests\Feature\Stubs\StubGrantee  $actor
     * @param  \SineMacula\Laravel\Authorization\Models\Permission|\SineMacula\Laravel\Authorization\Models\Role  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope|null  $scope
     * @return bool
     */
    private static function isPeerManaged(string $action, StubGrantee $actor, Permission|Role $target, ?GrantScope $scope = null): bool
    {
        return PeerAdministration::isPeerManaged(...self::operation($action, $actor, $target, $scope));
    }

    /**
     * Return the operation of the action on the target for a new grantee, its
     * change, and the actor as a subject.
     *
     * @param  string  $action
     * @param  \Tests\Feature\Stubs\StubGrantee  $actor
     * @param  \SineMacula\Laravel\Authorization\Models\Permission|\SineMacula\Laravel\Authorization\Models\Role  $target
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope|null  $scope
     * @return array{
     *     \SineMacula\Laravel\Authorization\Administration\OperationResource,
     *     \SineMacula\Laravel\Authorization\Administration\OperationChange,
     *     \SineMacula\Laravel\Authorization\Subject
     * }
     */
    private static function operation(string $action, StubGrantee $actor, Permission|Role $target, ?GrantScope $scope = null): array
    {
        $operation = OperationResource::grant($action, self::user('grantee'), $target, $scope ?? GrantScope::platform());

        self::assertNotNull($operation->change);

        return [$operation, $operation->change, new Subject($actor, $actor)];
    }

    /**
     * Return the platform role of the name, ranked most senior.
     *
     * @param  string  $name
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function role(string $name): Role
    {
        return Role::query()->create(['name' => $name, 'rank' => 1]);
    }

    /**
     * Return the identity with the id, holding the role platform-wide.
     *
     * @param  string  $id
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @return \Tests\Feature\Stubs\StubGrantee
     *
     * @throws \Throwable
     */
    private static function holder(string $id, Role $role): StubGrantee
    {
        $user = self::user($id);

        GrantService::instance()?->grantRole($user, $role);

        return $user;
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
