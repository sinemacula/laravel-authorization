<?php

declare(strict_types = 1);

namespace Tests\Feature\Administration;

use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\OperationChange;
use SineMacula\Laravel\Authorization\Administration\OperationConstraints;
use SineMacula\Laravel\Authorization\Administration\OperationResource;
use SineMacula\Laravel\Authorization\Administration\RankComparison;
use SineMacula\Laravel\Authorization\Administration\RevokedGrants;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Contracts\IdentityDirectory;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Enums\WideningReason;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Events\DecisionEvaluated;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleExclusionService;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\RoleReach;
use Tests\Concerns\ActivatesBreakGlass;
use Tests\Concerns\ActsAsAdministrator;
use Tests\Concerns\AssertsDelegatedRefusals;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubSecondGrantee;
use Tests\Fixtures\GrantHooks\PrincipalSubjectResolver;
use Tests\Fixtures\GrantHooks\RecordingGrantHook;
use Tests\Fixtures\GrantScope\ListedIdentityDirectory;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\TestCase;

/**
 * Feature tests for a delegated sync that swaps a grantee's role: each role it
 * grants is weighed on the rank its revocations leave.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(OperationConstraints::class)]
#[CoversClass(RankComparison::class)]
#[CoversClass(OperationChange::class)]
#[CoversClass(OperationResource::class)]
#[CoversClass(RevokedGrants::class)]
#[CoversClass(GrantChanges::class)]
final class RoleSwapTest extends TestCase
{
    use ActivatesBreakGlass, ActsAsAdministrator, AssertsDelegatedRefusals;

    /** @var \SineMacula\Laravel\Authorization\Models\Role The peer-managed role, as senior as the actor. */
    private Role $owner;

    /** @var \SineMacula\Laravel\Authorization\Models\Role The role swapped in, junior to the actor. */
    private Role $member;

    /** @var \Tests\Feature\Stubs\StubGrantee The grantee whose role is swapped. */
    private StubGrantee $user;

    /** @var \SineMacula\Laravel\Authorization\Administration\ActingContext An actor holding the peer-managed role. */
    private ActingContext $peer;

    /**
     * Create a holder of the peer-managed role to act, and a grantee.
     *
     * @return void
     *
     * @throws \Throwable
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        config(['authorization.rank.peer_managed_roles' => [['name' => 'owner', 'guard' => null]]]);

        $this->owner  = Role::query()->create(['name' => 'owner', 'rank' => 1]);
        $this->member = Role::query()->create(['name' => 'member', 'rank' => 5]);
        $this->user   = StubGrantee::query()->create(['id' => 'user-1']);
        $this->peer   = self::administrator(rank: null);

        self::grants()->grantRole(StubGrantee::query()->findOrFail('admin-1'), $this->owner);
    }

    /**
     * A holder of a peer-managed role swaps another holder's for a junior role
     * in one sync, though granting the junior role alone is refused.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPeerSwapsAPeerManagedRole(): void
    {
        self::grants()->grantRole($this->user, $this->owner);

        self::assertDelegatedRefusal(DecisionReason::ADMINISTRATION_RANK, fn (): mixed => self::grants()->grantRole($this->user, $this->member, actor: $this->peer));

        $this->swapRole();

        self::assertSame(['member'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * An actor that may not take away the role held is refused the whole swap,
     * and so is one swapping in a role as senior as its own that is not
     * peer-managed.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheActorMustBeAllowedEveryRevocationAndGrant(): void
    {
        self::grants()->grantRole($this->user, $this->owner);

        $equal   = self::administrator(id: 'admin-2', rank: 1);
        $coOwner = Role::query()->create(['name' => 'co-owner', 'rank' => 1]);

        self::assertDelegatedRefusal(DecisionReason::ADMINISTRATION_RANK, fn (): mixed => $this->swapRole($equal));
        self::assertDelegatedRefusal(DecisionReason::ADMINISTRATION_RANK, fn (): mixed => self::grants()->syncRoles($this->user, [$coOwner], actor: $this->peer));
        self::assertSame(['owner'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * A swap whose last grant is refused leaves every role as it was.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOneRefusedGrantLeavesEveryRoleHeld(): void
    {
        $senior = Role::query()->create(['name' => 'senior', 'rank' => 0]);

        self::grants()->grantRole($this->user, $this->owner);

        self::assertDelegatedRefusal(DecisionReason::ADMINISTRATION_RANK, fn (): mixed => self::grants()->syncRoles($this->user, [$this->member, $senior], actor: $this->peer));
        self::assertSame(['owner'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * A check of its own made while the swap is decided is weighed on all the
     * grantee holds.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACheckMadeMeanwhileSeesEveryRoleHeld(): void
    {
        config(['authorization.events.decisions.allows' => 'all']);
        $this->app?->forgetInstance('authorization');

        $other = Role::query()->create(['name' => 'other', 'rank' => 6]);
        $alone = OperationResource::grant(PackagePermissions::ROLE_GRANT, $this->user, $other, GrantScope::platform());

        /** @var \ArrayObject<int, \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason|null> $seen */
        $seen = new \ArrayObject;

        self::grants()->grantRole($this->user, $this->owner);

        Event::listen(DecisionEvaluated::class, function () use ($alone, $seen): void {
            if (\count($seen) > 0) {
                return;
            }

            $seen->append(null);
            $seen->append($this->peer->check($alone)->reason);
        });

        $this->swapRole();

        self::assertSame([null, DecisionReason::ADMINISTRATION_RANK], $seen->getArrayCopy());
        self::assertSame(['member'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * What the sync leaves held still counts wherever the grant reaches: the
     * same role in another tenant or application, or by a live break-glass
     * activation, and a role kept with another reach.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARoleLeftHeldStillCounts(): void
    {
        $tenant = new Reference('tenant', 'a');
        $refuse = fn (\Closure $call): mixed => self::assertDelegatedRefusal(DecisionReason::ADMINISTRATION_RANK, $call);

        self::grants()->grantRole($this->user, $this->owner);
        self::grants()->grantRole($this->user, $this->owner, tenant: $tenant);

        $refuse(fn (): mixed => $this->swapRole());
        $refuse(fn (): mixed => $this->swapRole(tenant: $tenant));

        self::grants()->revokeRole($this->user, $this->owner);

        $kept = [RoleReach::of($this->owner, includeSubtree: false), $this->member];

        $refuse(fn (): mixed => self::grants()->syncRoles($this->user, $kept, tenant: $tenant, actor: $this->peer));

        self::grants()->grantRole($this->user, $this->owner, application: 'billing');
        self::grants()->revokeRole($this->user, $this->owner, tenant: $tenant);
        self::grants()->grantRole($this->user, $this->owner);

        $refuse(fn (): mixed => $this->swapRole());

        self::grants()->revokeRole($this->user, $this->owner, application: 'billing');
        self::switchBreakGlass(true, ['roles' => ['owner' => []]]);
        self::activate($this->user, $this->owner);

        $refuse(fn (): mixed => $this->swapRole());
    }

    /**
     * A role held outside what the grant reaches does not count.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARoleHeldOutsideTheReachDoesNotCount(): void
    {
        $tenant = new Reference('tenant', 'a');

        self::grants()->grantRole($this->user, $this->owner, tenant: $tenant);
        self::grants()->grantRole($this->user, $this->owner, tenant: new Reference('tenant', 'b'));

        $this->swapRole(tenant: $tenant);

        self::assertDatabaseHas('authorizable_roles', ['authorizable_id' => 'user-1', 'tenant_id' => 'a', 'role_id' => $this->member->id]);
        self::assertDatabaseMissing('authorizable_roles', ['authorizable_id' => 'user-1', 'tenant_id' => 'a', 'role_id' => $this->owner->id]);
    }

    /**
     * A principal's role swapped within the reach it already had calls no grant
     * hook, and one swapped to a wider reach does.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyASwapToAWiderReachCallsTheGrantHook(): void
    {
        $tenant    = new Reference('tenant', 'a');
        $principal = StubSecondGrantee::query()->create(['id' => 'principal-1']);
        $hook      = new RecordingGrantHook;
        $swap      = fn (bool $isBelow): mixed => self::grants()->syncRoles($principal, [$this->member], actor: $this->peer, tenant: $tenant, includeSubtree: $isBelow);

        $this->app?->instance(SubjectResolver::class, new PrincipalSubjectResolver(['principal-1' => $this->user]));
        $this->app?->instance(IdentityDirectory::class, new ListedIdentityDirectory([ListedIdentityDirectory::key(Reference::of($this->user)) => [Reference::of($principal)]]));

        self::grants()->grantRole($principal, $this->owner, tenant: $tenant, includeSubtree: false);

        $this->app?->instance(GrantHook::class, $hook);

        $swap(false);

        self::assertDatabaseHas('authorizable_roles', ['authorizable_id' => 'principal-1', 'role_id' => $this->member->id]);
        self::assertSame([], $hook->reasons());

        self::grants()->syncRoles($principal, [$this->owner], tenant: $tenant, includeSubtree: false);

        $swap(true);

        self::assertSame([[WideningReason::NEW_SUBTREE->value]], $hook->reasons());
    }

    /**
     * The removal hook sees the role dropped while the grantee still holds it,
     * and its refusal leaves the whole swap unmade.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRemovalHookMayRefuseTheSwap(): void
    {
        self::grants()->grantRole($this->user, $this->owner);

        $held    = [];
        $refusal = null;
        $hook    = new RecordingRemovalHook(function () use (&$held): void {
            $held = $this->user->fresh()?->getRoleNames();

            throw new GrantRefusedException('The last owner stays.');
        });

        $this->app?->instance(GrantRemovalHook::class, $hook);

        try {
            $this->swapRole();
        } catch (GrantRefusedException $exception) {
            $refusal = $exception;
        }

        self::assertNotNull($refusal);
        self::assertSame(['owner'], $held);
        self::assertSame([[[PackagePermissions::ROLE_REVOKE, GrantChanges::key($this->owner), true]]], $hook->changes());
        self::assertSame(['owner'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * Two roles that exclude each other may be swapped, never being held
     * together.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRolesThatExcludeEachOtherMayBeSwapped(): void
    {
        RoleExclusionService::instance()?->declare($this->owner, $this->member);

        self::grants()->grantRole($this->user, $this->owner);

        $this->swapRole();

        self::assertSame(['member'], $this->user->fresh()?->getRoleNames());
    }

    /**
     * Sync the grantee's roles in the tenant to the junior role alone, as the
     * actor, or the peer when none is given.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return mixed
     *
     * @throws \Throwable
     */
    private function swapRole(?ActingContext $actor = null, ?Reference $tenant = null): mixed
    {
        return self::grants()->syncRoles($this->user, [$this->member], actor: $actor ?? $this->peer, tenant: $tenant);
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
