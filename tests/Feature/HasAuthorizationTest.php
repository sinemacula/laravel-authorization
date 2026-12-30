<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversTrait;
use SineMacula\Laravel\Authorization\Concerns\HasAuthorization;
use SineMacula\Laravel\Authorization\Contracts\AuthorizationMutation;
use SineMacula\Laravel\Authorization\Enums\OperationCause;
use SineMacula\Laravel\Authorization\Evaluation\Policy as EvaluationPolicy;
use SineMacula\Laravel\Authorization\Events\Grantee\PermissionRevoked;
use SineMacula\Laravel\Authorization\Events\Grantee\PolicyDetached;
use SineMacula\Laravel\Authorization\Events\Grantee\RoleRevoked;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\GrantService;
use Tests\Concerns\ActsAsTenant;
use Tests\Concerns\ReadsDispatchedEvents;
use Tests\Feature\Stubs\NumberedGrantee;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for the composed grantee trait: a grantee is active unless it
 * says otherwise, its grants go when it is deleted, and integer keys work on
 * every supported database.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversTrait(HasAuthorization::class)]
final class HasAuthorizationTest extends TestCase
{
    use ActsAsTenant, ReadsDispatchedEvents;

    /**
     * A grantee is active unless the model says otherwise.
     *
     * @return void
     */
    public function testAGranteeIsActiveByDefault(): void
    {
        self::assertTrue(StubGrantee::create(['id' => 'user-1'])->isAuthorizationActive());
    }

    /**
     * Deleting a grantee removes its grants, and only its own.
     *
     * @return void
     */
    public function testDeletingAGranteeRemovesItsGrants(): void
    {
        $user  = StubGrantee::create(['id' => 'user-1']);
        $other = StubGrantee::create(['id' => 'user-2']);
        $role  = Role::create(['name' => 'editor']);

        $user->assignRole($role);
        $other->assignRole($role);
        $user->givePermission(Permission::create(['name' => 'posts:edit']));

        $user->delete();

        self::assertSame(['user-2'], DB::table('authorizable_roles')->pluck('authorizable_id')->all());
        self::assertSame(0, DB::table('authorizable_permissions')->count());
    }

    /**
     * What a deleted grantee held is reported as trusted, naming no actor even
     * with a user signed in, and as caused by the deletion, its inline policies
     * and boundary included; revoking the same directly has no cause.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testWhatADeletedGranteeHeldSaysItWasDeleted(): void
    {
        $user = StubGrantee::create(['id' => 'user-1']);
        $role = Role::create(['name' => 'editor']);

        $user->assignRole($role);
        $user->attachPolicy($user->createInlinePolicy('own', ['version' => 1, 'statements' => []]));
        app(BoundaryService::class)->set($user, Policy::create(['name' => 'cap', 'document' => ['version' => 1, 'statements' => []]]));

        Auth::setUser(new GenericUser(['id' => 'admin-1']));

        /** @var \ArrayObject<string, array{bool, \SineMacula\Laravel\Authorization\Support\Reference|null, \SineMacula\Laravel\Authorization\Enums\OperationCause|null}> $calls */
        $calls = new \ArrayObject;

        Event::listen(AuthorizationMutation::class, static function (AuthorizationMutation $event) use ($calls): void {
            $calls[$event->operation()] = [$event->isTrusted(), $event->actor(), $event->cause()];
        });

        $user->delete();

        $deleted = [true, null, OperationCause::GRANTEE_DELETED];

        self::assertEqualsCanonicalizing(['grantee.boundary.removed', 'grantee.policy.detached', 'grantee.role.revoked', 'policy.deleted'], \array_keys($calls->getArrayCopy()));

        foreach ($calls as $call) {
            self::assertSame($deleted, $call);
        }

        $other = StubGrantee::create(['id' => 'user-2']);

        $other->assignRole($role);
        app(GrantService::class)->revokeAll($other);

        self::assertSame([true, null, null], $calls['grantee.role.revoked']);
    }

    /**
     * Deleting a grantee while scoped to one tenant revokes its grants in every
     * tenant and application, a role another tenant owns among them, and
     * reports each.
     *
     * @return void
     */
    public function testDeletingAGranteeInATenantRevokesItsGrantsEverywhere(): void
    {
        $tenantA = self::createTenant('tenant-a');
        $tenantB = self::createTenant('tenant-b');
        $user    = StubGrantee::create(['id' => 'user-1']);
        $editor  = Role::create(['name' => 'editor']);

        $user->assignRole($editor, tenant: $tenantA);
        StubGrantee::create(['id' => 'user-2'])->assignRole($editor, tenant: $tenantA);
        $user->assignRole(Role::create(['name' => 'b-role'] + self::ownedBy($tenantB)), tenant: $tenantB);
        $user->givePermission(Permission::create(['name' => 'posts:edit']));
        $user->attachPolicy(Policy::create(['name' => 'readers', 'document' => ['version' => 1, 'statements' => []]]), application: 'admin');

        $this->actAsTenant($tenantA);

        Event::fake([RoleRevoked::class, PermissionRevoked::class, PolicyDetached::class]);

        $user->delete();

        $events  = [...self::dispatchedEvents(RoleRevoked::class), ...self::dispatchedEvents(PermissionRevoked::class), ...self::dispatchedEvents(PolicyDetached::class)];
        $revoked = \array_map(
            static fn (PermissionRevoked|PolicyDetached|RoleRevoked $event): array => [
                $event::class, $event->grantee->getKey(), $event->name, $event->scope->tenant?->getKey(), $event->scope->application,
            ],
            $events,
        );

        self::assertEqualsCanonicalizing([
            [RoleRevoked::class, 'user-1', 'editor', 'tenant-a', null],
            [RoleRevoked::class, 'user-1', 'b-role', 'tenant-b', null],
            [PermissionRevoked::class, 'user-1', 'posts:edit', null, null],
            [PolicyDetached::class, 'user-1', 'readers', null, 'admin'],
        ], $revoked);
        self::assertSame(['user-2'], DB::table('authorizable_roles')->pluck('authorizable_id')->all());
        self::assertSame(0, DB::table('authorizable_permissions')->count() + DB::table('authorizable_policies')->count());
    }

    /**
     * A soft delete keeps the grants, so restoring the grantee restores its
     * access; a force delete removes them.
     *
     * @return void
     */
    public function testASoftDeleteKeepsTheGrantsUntilAForceDelete(): void
    {
        $user = NumberedGrantee::create(['name' => 'Ada']);

        $user->assignRole(Role::create(['name' => 'editor']));
        $user->delete();

        self::assertSame(1, DB::table('authorizable_roles')->count());

        $user->restore(); // @phpstan-ignore staticMethod.dynamicCall

        self::assertSame(['editor'], $user->getRoles());

        $user->forceDelete();

        self::assertSame(0, DB::table('authorizable_roles')->count());
    }

    /**
     * A grantee with an integer key holds and resolves roles, permissions and
     * policies, alone and eager-loaded alongside others.
     *
     * @return void
     */
    public function testAnIntegerKeyedGranteeResolvesItsGrants(): void
    {
        $first  = NumberedGrantee::create(['name' => 'Ada']);
        $second = NumberedGrantee::create(['name' => 'Grace']);
        $role   = Role::create(['name' => 'editor']);

        $role->givePermission(Permission::create(['name' => 'posts:edit']));
        $first->assignRole($role);
        $second->givePermission(Permission::create(['name' => 'posts:read']));
        $second->attachPolicy(Policy::create(['name' => 'readers', 'document' => ['version' => 1, 'statements' => []]]));

        self::assertSame(['editor'], $first->getRoles());
        self::assertSame(['posts:edit'], $first->getPermissions());
        self::assertSame(['posts:read'], $second->getPermissions());
        self::assertSame(['readers'], \array_map(static fn (EvaluationPolicy $policy): string => $policy->name, $second->getPolicies()));

        $loaded = NumberedGrantee::query()->with(['roles', 'permissions', 'policies'])->orderBy('id')->get();

        self::assertSame([['editor'], []], $loaded->map(static fn (NumberedGrantee $user): array => $user->roles->pluck('name')->all())->all());
        self::assertSame([[], ['posts:read']], $loaded->map(static fn (NumberedGrantee $user): array => $user->permissions->pluck('name')->all())->all());
        self::assertSame([[], ['readers']], $loaded->map(static fn (NumberedGrantee $user): array => $user->policies->pluck('name')->all())->all());
    }
}
