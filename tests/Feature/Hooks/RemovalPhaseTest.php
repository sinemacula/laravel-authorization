<?php

declare(strict_types = 1);

namespace Tests\Feature\Hooks;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Events\Grantee\RoleRevoked;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\GrantHookRecursionException;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Exceptions\NestedGrantException;
use SineMacula\Laravel\Authorization\Exceptions\TransactionConflictException;
use SineMacula\Laravel\Authorization\Hooks\GrantedTarget;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks;
use SineMacula\Laravel\Authorization\Hooks\GrantTerms;
use SineMacula\Laravel\Authorization\Hooks\HookRunner;
use SineMacula\Laravel\Authorization\Hooks\RemovalPhase;
use SineMacula\Laravel\Authorization\Hooks\RemovedGrant;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\GrantPruner;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\Support\GrantChange;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\RoleReach;
use Tests\Concerns\ActsAsAdministrator;
use Tests\Concerns\RacesDelegatedCalls;
use Tests\Concerns\RecordsRowLocks;
use Tests\Concerns\ReportsEveryDecision;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\Concerns\UsesAnAuthorizationConnection;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\Fixtures\RemovalHooks\RefusingRemovalHook;
use Tests\TestCase;

/**
 * Feature tests for the removal hook phase: the hook called with every live
 * grant a call takes away or narrows before the package takes any lock, a veto
 * rolling everything back, a grantee's deletion refused inside a transaction,
 * the paths it is not called on, and the check of the final changes under the
 * lock, with its retry and, inside the application's transaction, the conflict
 * thrown for it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RemovalPhase::class)]
#[CoversClass(HookRunner::class)]
final class RemovalPhaseTest extends TestCase
{
    use ActsAsAdministrator, RacesDelegatedCalls, RecordsRowLocks, ReportsEveryDecision, StoresDeclaredRoles, UsesAnAuthorizationConnection;

    /**
     * With nothing bound, or the composite holding no hook, nothing is read for
     * the hook, before the locks or after them.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testWithNoHookNothingIsRead(): void
    {
        $read    = new \ArrayObject;
        $propose = static function () use ($read): array {
            $read->append(true);

            return [];
        };

        self::assertInstanceOf(GrantRemovalHooks::class, app(GrantRemovalHook::class));

        RemovalPhase::before(Operation::begin(), self::user(), $propose)->assertCovers($propose);

        $this->app?->offsetUnset(GrantRemovalHook::class);

        RemovalPhase::before(Operation::begin(), self::user(), $propose)->assertCovers($propose);

        self::assertCount(0, $read);
    }

    /**
     * The hook phase reads nothing under a lock, and the check after the locks
     * reads every row it relies on under one; an inactive phase checks no
     * write.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOnlyTheCheckReadsUnderALock(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);

        self::grants()->grantRole($user, $role);

        $this->hook();

        $locks   = $this->recordRowLocks();
        $propose = static fn (bool $isLocked): array => RemovalPhase::everything(Reference::of($user), $isLocked);
        $phase   = RemovalPhase::before(Operation::begin(), $user, $propose);

        self::assertCount(0, $locks);

        $phase->assertCovers($propose);

        self::assertNotCount(0, $locks);

        $this->app?->offsetUnset(GrantRemovalHook::class);

        $change = new RemovedGrant('authorization:role.grant', GrantedTarget::of($role), null, null, new GrantTerms(true, null), new GrantTerms(false, null));

        RemovalPhase::before(Operation::begin(), $user, $propose)->assertWrote([$change]);

        $this->expectExceptionObject(DependencyChangedException::removal());

        $phase->assertWrote([null, $change]);
    }

    /**
     * The hook is handed each declared role's key when everything a grantee
     * holds is taken away, in as many queries however many roles it holds.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheHookSeesEachDeclaredRolesKey(): void
    {
        $few  = self::user('few');
        $many = self::user('many');
        $hook = $this->hook();

        foreach (\range(1, 8) as $index) {
            self::grants()->grantRole($many, self::declaredRole("team.role-{$index}", "role-{$index}"));
        }

        self::grants()->grantRole($few, 'role-1');

        self::grants()->grantRole($many, Role::query()->create(['name' => 'made-by-hand']));

        $read = static function (StubGrantee $grantee): int {
            DB::flushQueryLog();
            DB::enableQueryLog();
            RemovalPhase::everything(Reference::of($grantee), false);

            return \count(DB::getQueryLog());
        };

        self::assertSame($read($few), $read($many));

        self::grants()->revokeAll($many);

        $keys = \array_map(static fn (RemovedGrant $change): ?string => $change->target->catalogueKey, $hook->removals[0]->changes);

        self::assertEqualsCanonicalizing([null, ...\array_map(static fn (int $index): string => "team.role-{$index}", \range(1, 8))], $keys);
    }

    /**
     * A write narrows a live grant held only when it rewrote it with an earlier
     * expiry or without its reach below its tenant.
     *
     * @return void
     */
    public function testAWriteNarrowsOnlyWhatItRewroteNarrower(): void
    {
        $role  = Role::query()->create(['name' => 'owner']);
        $day   = Carbon::now('UTC')->addDay();
        $week  = Carbon::now('UTC')->addWeek();
        $below = GrantScope::platform();
        $node  = new GrantScope(self::tenant('acct1'), null, false);
        $of    = static function (GrantScope $scope, GrantChange $change, ?\DateTimeInterface $expiresAt) use ($role): ?array {
            $narrowed = RemovalPhase::narrowing(GrantTarget::ROLE, $role, $scope, $change, $expiresAt);

            return $narrowed === null
                ? null
                : [$narrowed->held->includeSubtree, $narrowed->held->expiresAt?->getTimestamp(), $narrowed->kept?->includeSubtree, $narrowed->kept?->expiresAt?->getTimestamp()];
        };

        self::assertNull($of($below, new GrantChange(GrantOutcome::GRANTED), $day));
        self::assertNull($of($below, new GrantChange(GrantOutcome::REARMED, $week, true), $day));
        self::assertNull($of($below, new GrantChange(GrantOutcome::EXPIRY_CHANGED, $day, true), $week));
        self::assertSame([true, $week->getTimestamp(), true, $day->getTimestamp()], $of($below, new GrantChange(GrantOutcome::EXPIRY_CHANGED, $week, true), $day));
        self::assertSame([true, null, true, $day->getTimestamp()], $of($below, new GrantChange(GrantOutcome::EXPIRY_CHANGED, null, true), $day));
        self::assertSame([true, null, false, null], $of($node, new GrantChange(GrantOutcome::REACH_CHANGED, null, true), null));
        self::assertNull($of($node, new GrantChange(GrantOutcome::REACH_CHANGED, null, false), null));
    }

    /**
     * A grantee that is a role is never handed to the hook.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARoleGranteeIsNeverHandedToTheHook(): void
    {
        $hook = $this->hook();
        $role = Role::query()->create(['name' => 'carrier']);

        RemovalPhase::before(Operation::begin(), $role, static fn (): array => self::fail('The role was proposed.'));

        self::assertSame([], $hook->removals);
    }

    /**
     * A revocation hands the hook the live grant it takes away, as held, with
     * the operation and the grantee; one the grantee does not hold, or holds
     * expired, calls no hook.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevocationHandsTheHookTheLiveGrant(): void
    {
        $user    = self::user();
        $owner   = Role::query()->create(['name' => 'owner']);
        $lapsed  = Role::query()->create(['name' => 'lapsed']);
        $expires = Carbon::now('UTC')->addDay()->startOfSecond();

        self::grants()->grantRole($user, $owner, $expires, tenant: self::tenant('acct1'), includeSubtree: false);
        self::grants()->grantRole($user, $lapsed, Carbon::now('UTC')->addMinute(), tenant: self::tenant('acct1'));

        $hook = $this->hook();

        $this->travel(2)->minutes();

        self::grants()->revokeRole($user, $lapsed, tenant: self::tenant('acct1'));
        self::grants()->revokeRole($user, Role::query()->create(['name' => 'unheld']), tenant: self::tenant('acct1'));

        self::assertSame([], $hook->changes());

        self::grants()->revokeRole($user, $owner, tenant: self::tenant('acct1'));

        [$removal] = $hook->removals;
        [$change]  = $removal->changes;

        self::assertTrue($removal->isTrusted);
        self::assertSame([$user->getMorphClass(), 'u1'], [$removal->grantee->type, $removal->grantee->id]);
        self::assertSame([[['authorization:role.revoke', GrantChanges::key($owner), true]]], $hook->changes());
        self::assertSame('acct1', $change->tenant?->id);
        self::assertFalse($change->held->includeSubtree);
        self::assertSame($expires->getTimestamp(), $change->held->expiresAt?->getTimestamp());
        self::assertSame([], self::rolesOf($user));
    }

    /**
     * A sync hands the hook each live grant it drops, and each it keeps but
     * narrows to its tenant alone, keeping the expiry; one kept as it holds,
     * none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASyncHandsTheHookWhatItDropsAndNarrows(): void
    {
        $user    = self::user();
        $tenant  = self::tenant('acct1');
        $kept    = Role::query()->create(['name' => 'kept']);
        $dropped = Role::query()->create(['name' => 'dropped']);
        $same    = Role::query()->create(['name' => 'same']);
        $node    = Role::query()->create(['name' => 'node']);

        self::grants()->grantRole($user, $kept, tenant: $tenant);
        self::grants()->grantRole($user, $dropped, tenant: $tenant);
        self::grants()->grantRole($user, $same, tenant: $tenant);
        self::grants()->grantRole($user, $node, tenant: $tenant, includeSubtree: false);

        $hook = $this->hook();

        self::grants()->syncRoles($user, [RoleReach::of($kept, includeSubtree: false), $same, RoleReach::of($node, includeSubtree: false)], tenant: $tenant);

        $changes = $hook->changes()[0];

        \sort($changes);

        self::assertSame([
            ['authorization:role.grant', GrantChanges::key($kept), false],
            ['authorization:role.revoke', GrantChanges::key($dropped), true],
        ], $changes);
        $narrowed = \array_values(\array_filter($hook->removals[0]->changes, static fn ($change): bool => !$change->isRemoved()));

        self::assertSame([true, false], [$narrowed[0]->held->includeSubtree, $narrowed[0]->kept?->includeSubtree]);
    }

    /**
     * Granting a live grant again with an earlier expiry, an expiry where it
     * had none, or without its reach below its tenant hands the hook its
     * narrowing; with a later expiry, none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGrantThatShortensALiveGrantIsHanded(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);
        $week = Carbon::now('UTC')->addWeek()->startOfSecond();
        $day  = Carbon::now('UTC')->addDay()->startOfSecond();

        self::grants()->grantRole($user, $role, $week);

        $hook = $this->hook();

        self::grants()->grantRole($user, $role, Carbon::now('UTC')->addMonth());

        self::assertSame([], $hook->changes());

        self::grants()->grantRole($user, $role, $day);

        [$change] = $hook->removals[0]->changes;

        self::assertSame('authorization:role.grant', $change->action);
        self::assertSame($day->getTimestamp(), $change->kept?->expiresAt?->getTimestamp());
        self::assertFalse($change->isRemoved());

        $forever = Role::query()->create(['name' => 'forever']);
        $below   = Role::query()->create(['name' => 'below']);

        self::grants()->grantRole($user, $forever);
        self::grants()->grantRole($user, $below, tenant: self::tenant('acct1'));
        self::grants()->grantRole($user, $forever, $week);
        self::grants()->grantRole($user, $below, tenant: self::tenant('acct1'), includeSubtree: false);

        self::assertSame([
            [['authorization:role.grant', GrantChanges::key($role), false]],
            [['authorization:role.grant', GrantChanges::key($forever), false]],
            [['authorization:role.grant', GrantChanges::key($below), false]],
        ], $hook->changes());
    }

    /**
     * Revoking everything hands the hook every live grant of every kind, in
     * every scope, and no expired one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRevokingEverythingHandsEveryLiveGrant(): void
    {
        $user       = self::user();
        $role       = Role::query()->create(['name' => 'owner']);
        $permission = Permission::query()->create(['name' => 'posts:read']);

        self::grants()->grantRole($user, $role, tenant: self::tenant('acct1'));
        self::grants()->grantRole($user, $role, tenant: self::tenant('acct2'));
        self::grants()->grantPermission($user, $permission);
        self::grants()->grantRole($user, Role::query()->create(['name' => 'lapsed']), Carbon::now('UTC')->addMinute());

        $hook = $this->hook();

        $this->travel(2)->minutes();

        self::grants()->revokeAll($user);

        $changes = $hook->changes()[0];

        \sort($changes);

        self::assertSame([
            ['authorization:permission.revoke', GrantChanges::key($permission), true],
            ['authorization:role.revoke', GrantChanges::key($role), true],
            ['authorization:role.revoke', GrantChanges::key($role), true],
        ], $changes);
    }

    /**
     * A veto rolls the whole call back: nothing is revoked and no event is
     * dispatched; the same holds for a delegated call.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAVetoRollsEverythingBack(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);

        self::grants()->grantRole($user, $role);

        $refusing = new RefusingRemovalHook;
        $events   = new \ArrayObject;

        $this->app?->instance(GrantRemovalHook::class, $refusing);

        Event::listen(RoleRevoked::class, static fn (RoleRevoked $event) => $events->append($event));

        foreach ([null, self::administrator()] as $actor) {
            try {
                self::grants()->revokeRole($user, $role, actor: $actor);

                self::fail('The revocation was made.');
            } catch (GrantRefusedException $refusal) {
                self::assertSame('Refused by the test removal hook.', $refusal->getMessage());
            }
        }

        self::assertSame(2, $refusing->refused);
        self::assertSame([GrantChanges::key($role)], self::rolesOf($user));
        self::assertCount(0, $events);
    }

    /**
     * A grantee deleted inside a transaction is kept, with its grants, when the
     * hook refuses the revocation its deletion makes.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADeletionInsideATransactionIsRolledBackOnARefusal(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);

        self::grants()->grantRole($user, $role);

        $this->app?->instance(GrantRemovalHook::class, new RefusingRemovalHook);

        try {
            DB::transaction(static fn () => $user->delete());

            self::fail('The grantee was deleted.');
        } catch (GrantRefusedException) {
            self::assertTrue(StubGrantee::query()->whereKey('u1')->exists());
            self::assertSame([GrantChanges::key($role)], self::rolesOf($user));
        }
    }

    /**
     * The grants of a grantee that no longer exists are pruned without the
     * hook.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnOrphanIsPrunedWithoutTheHook(): void
    {
        $user = self::user();

        self::grants()->grantRole($user, Role::query()->create(['name' => 'owner']));

        StubGrantee::query()->whereKey('u1')->toBase()->delete();

        $hook = $this->hook();

        app(GrantPruner::class)->prune(100);

        self::assertSame([], $hook->removals);
        self::assertSame([], self::rolesOf($user));
    }

    /**
     * A hook may call no management service, and a removal made inside another
     * operation's work is refused.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRecursionAndNestingAreRefused(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);

        self::grants()->grantRole($user, $role);

        $this->hook(static function () use ($user, $role): void {
            self::grants()->revokeRole($user, $role);
        });

        try {
            self::grants()->revokeRole($user, $role);

            self::fail('The hook called a management service.');
        } catch (GrantHookRecursionException) {
            self::assertSame([GrantChanges::key($role)], self::rolesOf($user));
        }

        $this->hook();
        $this->expectException(NestedGrantException::class);
        $this->expectExceptionMessage('A grant that is taken away or narrowed cannot be made inside another management call');

        OperationScope::run(Operation::begin(), static fn (): int => self::grants()->revokeRole($user, $role));
    }

    /**
     * A held row that changes between the hook phase and the check after the
     * locks conflicts, and, when the call opened the outermost transaction, is
     * tried again from the start, the hook seeing the row as it now stands;
     * trusted and delegated alike.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAHeldRowChangedMeanwhileIsTriedAgainWithTheHook(): void
    {
        $this->useAnAuthorizationConnection();

        foreach (['trusted' => null, 'delegated' => self::administrator()] as $mode => $actor) {
            $user  = self::user('u-' . $mode);
            $role  = Role::query()->create(['name' => 'owner-' . $mode]);
            $later = Carbon::now('UTC')->addWeek()->startOfSecond();

            self::grants()->grantRole($user, $role);

            $hook  = $this->hook();
            $raced = self::extendAfterTheHookPhase($user, $role, $later);

            self::assertSame(1, self::grants()->revokeRole($user, $role, actor: $actor), $mode);
            self::assertCount(1, $raced, $mode);
            self::assertCount(2, $hook->removals, $mode);
            self::assertNull($hook->removals[0]->changes[0]->held->expiresAt, $mode);
            self::assertSame($later->getTimestamp(), $hook->removals[1]->changes[0]->held->expiresAt?->getTimestamp(), $mode);
            self::assertSame([], self::rolesOf($user, 'authorization'), $mode);
        }
    }

    /**
     * A grant the hook was handed that is revoked before the check after the
     * locks leaves fewer changes than the hook allowed, which conflicts too:
     * the call is tried again, the hook handed what is left.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChangeTheHookSawThatVanishesIsTriedAgain(): void
    {
        $this->useAnAuthorizationConnection();

        $user  = self::user();
        $first = Role::query()->create(['name' => 'first']);
        $gone  = Role::query()->create(['name' => 'gone']);

        self::grants()->grantRole($user, $first);
        self::grants()->grantRole($user, $gone);

        $hook = $this->hook();

        self::raceOnQuery('/^select role_id as target_id, tenant_type/', static function () use ($user, $gone): void {
            GrantChanges::table(GrantTarget::ROLE, Reference::of($user), null, GrantScope::platform())->revoke([GrantChanges::key($gone)]);
        });

        self::grants()->revokeAll($user);

        self::assertSame([2, 1], \array_map(static fn (GrantRemoval $removal): int => \count($removal->changes), $hook->removals));
        self::assertSame([], self::rolesOf($user, 'authorization'));
    }

    /**
     * A grant that narrows a row written after the check, which the hook never
     * saw, conflicts at the write, and is tried again with the hook.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testANarrowingOfARowWrittenAfterTheCheckIsTriedAgain(): void
    {
        $this->useAnAuthorizationConnection();

        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);
        $hook = $this->hook();

        self::raceOnQuery('/^select role_id as target_id, expires_at, include_subtree from authorizable_roles/', static function () use ($user, $role): void {
            GrantChanges::table(GrantTarget::ROLE, Reference::of($user), null, GrantScope::platform())->grant(GrantChanges::key($role), null);
        }, 2);

        self::grants()->grantRole($user, $role, Carbon::now('UTC')->addDay());

        self::assertSame([[['authorization:role.grant', GrantChanges::key($role), false]]], $hook->changes());
    }

    /**
     * Revoking everything revokes only the rows it read, so a grant written
     * after them is kept, never taken unseen.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRevokingEverythingKeepsAGrantWrittenAfterTheRead(): void
    {
        $user  = self::user();
        $first = Role::query()->create(['name' => 'first']);
        $later = Role::query()->create(['name' => 'later']);

        self::grants()->grantRole($user, $first);

        $hook = $this->hook();

        self::raceOnQuery('/^select role_id as target_id, tenant_type/', static function () use ($user, $later): void {
            GrantChanges::table(GrantTarget::ROLE, Reference::of($user), null, GrantScope::platform())->grant(GrantChanges::key($later), null);
        }, 2);

        self::assertSame(1, self::grants()->revokeAll($user));
        self::assertSame([[['authorization:role.revoke', GrantChanges::key($first), true]]], $hook->changes());
        self::assertSame([GrantChanges::key($later)], self::rolesOf($user));
    }

    /**
     * Inside a transaction the application opened, the same race is thrown as
     * `TransactionConflictException` rather than tried again, nothing revoked.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARaceInsideTheApplicationsTransactionIsThrownForIt(): void
    {
        $user = self::user();
        $role = Role::query()->create(['name' => 'owner']);

        self::grants()->grantRole($user, $role);

        $hook = $this->hook();

        self::extendAfterTheHookPhase($user, $role, Carbon::now('UTC')->addWeek());

        try {
            self::grants()->revokeRole($user, $role);

            self::fail('The revocation was made.');
        } catch (TransactionConflictException $conflict) {
            $previous = $conflict->getPrevious();

            self::assertInstanceOf(DependencyChangedException::class, $previous);
            self::assertTrue($previous->isUncovered());
        }

        self::assertCount(1, $hook->removals);
        self::assertSame([GrantChanges::key($role)], self::rolesOf($user));
    }

    /**
     * A delegated try made again inside a transaction the application opened,
     * after another conflict, never calls the hook again under the row locks
     * its failed try left held: it is thrown as `TransactionConflictException`,
     * keeping that conflict.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATryMadeAgainInsideTheApplicationsTransactionNeverCallsTheHookAgain(): void
    {
        $actor = self::administrator(['authorization:*', 'posts:*']);
        $user  = self::user();
        $role  = Role::query()->create(['name' => 'owner']);
        $more  = Permission::query()->create(['name' => 'comments:read']);

        self::grants()->grantRole($user, $role);

        $hook = $this->hook();

        $this->reportEveryDecision();

        self::raceWith(PackagePermissions::ROLE_REVOKE, static function () use ($actor, $more): void {
            GrantChanges::table(GrantTarget::PERMISSION, $actor->principal(), null, GrantScope::platform())->grant(GrantChanges::key($more), null);
        });

        try {
            self::grants()->revokeRole($user, $role, actor: $actor);

            self::fail('The revocation was tried again with its hook.');
        } catch (TransactionConflictException $conflict) {
            $removal = $conflict->getPrevious();

            self::assertInstanceOf(DependencyChangedException::class, $removal);
            self::assertSame(DependencyChangedException::removal()->getMessage(), $removal->getMessage());
            self::assertInstanceOf(DependencyChangedException::class, $removal->getPrevious());
            self::assertFalse($removal->getPrevious()->isUncovered());
        }

        self::assertCount(1, $hook->removals);
        self::assertSame([GrantChanges::key($role)], self::rolesOf($user));
    }

    /**
     * Bind a hook recording each removal and running what is given, and return
     * it.
     *
     * @param  (\Closure(\SineMacula\Laravel\Authorization\Hooks\GrantRemoval): void)|null  $during
     * @return \Tests\Fixtures\RemovalHooks\RecordingRemovalHook
     */
    private function hook(?\Closure $during = null): RecordingRemovalHook
    {
        $hook = new RecordingRemovalHook($during === null ? null : static function (GrantRemoval $removal) use ($during): void {
            $during($removal);
        });

        $this->app?->instance(GrantRemovalHook::class, $hook);

        return $hook;
    }

    /**
     * Give the grantee's platform-wide grant of the role a new expiry once the
     * hook phase has read it, as a concurrent call would (see
     * `RacesDelegatedCalls::raceOnQuery()`); return the SQL of the read it
     * landed after.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $user
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \DateTimeInterface  $expiresAt
     * @return \ArrayObject<int, string>
     */
    private static function extendAfterTheHookPhase(StubGrantee $user, Role $role, \DateTimeInterface $expiresAt): \ArrayObject
    {
        return self::raceOnQuery('/^select role_id as target_id, expires_at, include_subtree from authorizable_roles/', static function () use ($user, $role, $expiresAt): void {
            GrantChanges::table(GrantTarget::ROLE, Reference::of($user), null, GrantScope::platform())->grant(GrantChanges::key($role), $expiresAt);
        });
    }

    /**
     * Return the keys of the roles the grantee holds, in every scope, on the
     * connection given, else the default one.
     *
     * @param  \Tests\Feature\Stubs\StubGrantee  $user
     * @param  string|null  $connection
     * @return list<string>
     */
    private static function rolesOf(StubGrantee $user, ?string $connection = null): array
    {
        $keys = DB::connection($connection)->table('authorizable_roles')
            ->where('authorizable_type', $user->getMorphClass())
            ->where('authorizable_id', $user->getKey())
            ->pluck('role_id')
            ->all();

        return \array_values(\array_map(static fn (mixed $key): string => \is_scalar($key) ? (string) $key : '', $keys));
    }

    /**
     * Return a new grantee with the key.
     *
     * @param  string  $id
     * @return \Tests\Feature\Stubs\StubGrantee
     */
    private static function user(string $id = 'u1'): StubGrantee
    {
        /** @var \Tests\Feature\Stubs\StubGrantee */
        return StubGrantee::query()->firstOrCreate(['id' => $id]);
    }

    /**
     * Return the reference to the tenant with the key.
     *
     * @param  string  $id
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     */
    private static function tenant(string $id): Reference
    {
        return new Reference('tenant', $id);
    }

    /**
     * Return the grant service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\GrantService
     */
    private static function grants(): GrantService
    {
        /** @var \SineMacula\Laravel\Authorization\Services\GrantService */
        return app(GrantService::class);
    }
}
