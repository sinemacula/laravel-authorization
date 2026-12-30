<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\OperationResource;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Evaluation\Policy as EvaluationPolicy;
use SineMacula\Laravel\Authorization\Events\Grantee\BoundaryRemoved;
use SineMacula\Laravel\Authorization\Events\Grantee\PermissionRevoked;
use SineMacula\Laravel\Authorization\Events\Grantee\RoleRevoked;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\BoundaryService;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Services\Support\SyncPlan;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\ActsAsTenant;
use Tests\Feature\Stubs\ApiGuardedUser;
use Tests\Feature\Stubs\RecordingLogger;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\VanishedPolicy;
use Tests\TestCase;

/**
 * Feature tests for `GrantChanges`, which reads the grant tables for the grant
 * service and names the changes a sync or the revocation of everything makes.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(GrantChanges::class)]
final class GrantChangesTest extends TestCase
{
    use ActsAsTenant;

    /**
     * Reset the clock.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * A sync's changes are a grant of each kept row the grantee does not hold
     * live in the scope, a new one or an expired one, the row kept unchanged
     * for each it holds live, and a revocation of each dropped row with the
     * reach it had; a sync that changes nothing decides its revocation
     * unchanged.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASyncsChangesAreItsGrantsAndRevocations(): void
    {
        $user    = StubGrantee::create(['id' => 'user-1']);
        $live    = Role::create(['name' => 'live']);
        $expired = Role::create(['name' => 'expired']);
        $fresh   = Role::create(['name' => 'fresh']);
        $dropped = Role::create(['name' => 'dropped']);

        self::grants()->grantRole($user, $live);
        self::grants()->grantRole($user, $expired, Carbon::now()->addMinute());
        self::grants()->grantRole($user, $dropped, includeSubtree: false);

        Carbon::setTestNow(Carbon::now()->addHour());

        $reference = Reference::of($user);
        $scope     = GrantScope::platform();
        $table     = GrantChanges::table(GrantTarget::ROLE, $reference, null, $scope);
        $keep      = [$live->id => $live, $expired->id => $expired, $fresh->id => $fresh];
        $live      = $table->liveRows(\array_map(\strval(...), \array_keys($keep)));
        $changes   = GrantChanges::ofSync(new SyncPlan(GrantTarget::ROLE, $scope, $table, $keep), $reference, $live, [$dropped->id => false], null);

        self::assertSame([
            [PackagePermissions::ROLE_GRANT, 'live', true, true],
            [PackagePermissions::ROLE_GRANT, 'expired', false, null],
            [PackagePermissions::ROLE_GRANT, 'fresh', false, null],
            [PackagePermissions::ROLE_REVOKE, 'dropped', true, null],
        ], \array_map(self::summary(...), $changes));
        self::assertFalse($changes[3]->attributes()['subtree']);

        $withoutDropped = static fn (OperationResource $change): bool => $change->change?->revoked?->includes($reference, $dropped->id, $scope) ?? false;

        self::assertSame([true, true, true, false], \array_map($withoutDropped, $changes));

        $none = GrantChanges::ofSync(new SyncPlan(GrantTarget::ROLE, $scope, $table, []), $reference, [], [], null);

        self::assertSame([[PackagePermissions::ROLE_REVOKE, null, true, true]], \array_map(self::summary(...), $none));
        self::assertSame([$reference->type, 'user-1'], [$none[0]->attributes()['grantee_type'], $none[0]->attributes()['grantee_id']]);
    }

    /**
     * A row listed with a reach of its own is decided in the scope with that
     * reach: held live with the other reach, as a grant with the expiry it
     * keeps, the narrowing one judged narrowing; held live with the same reach,
     * kept unchanged; not held, granted with the sync's expiry. A row listed
     * with no reach of its own, held live with the other reach than the written
     * scope's, is kept unchanged in the written scope.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASyncDecidesARowListedWithItsReachInThatReach(): void
    {
        Carbon::setTestNow('2026-07-01 12:00:00');

        $user    = StubGrantee::create(['id' => 'user-1']);
        $tenant  = new Reference('stub_tenant', 'tenant-a');
        $widened = Role::create(['name' => 'widened']);
        $narrow  = Role::create(['name' => 'narrowed']);
        $same    = Role::create(['name' => 'same']);
        $plain   = Role::create(['name' => 'plain']);
        $fresh   = Role::create(['name' => 'fresh']);
        $held    = Carbon::parse('2026-08-01 12:00:00', 'UTC');
        $synced  = Carbon::parse('2026-09-01 12:00:00', 'UTC');

        self::grants()->grantRole($user, $widened, $held, tenant: $tenant, includeSubtree: false);
        self::grants()->grantRole($user, $narrow, $held, tenant: $tenant);
        self::grants()->grantRole($user, $same, tenant: $tenant, includeSubtree: false);
        self::grants()->grantRole($user, $plain, tenant: $tenant, includeSubtree: false);

        $reference = Reference::of($user);
        $written   = new GrantScope($tenant, null, true);
        $reaches   = [$widened->id => new GrantScope($tenant, null, true), $narrow->id => new GrantScope($tenant, null, false), $same->id => new GrantScope($tenant, null, false)];
        $keep      = [$widened->id => $widened, $narrow->id => $narrow, $same->id => $same, $plain->id => $plain, $fresh->id => $fresh];
        $table     = GrantChanges::table(GrantTarget::ROLE, $reference, null, $written);
        $live      = $table->liveRows(\array_map(\strval(...), \array_keys($keep)));
        $changes   = GrantChanges::ofSync(new SyncPlan(GrantTarget::ROLE, $written, $table, $keep, [], $reaches), $reference, $live, [], $synced);

        self::assertSame([
            [PackagePermissions::ROLE_GRANT, 'widened', false, null],
            [PackagePermissions::ROLE_GRANT, 'narrowed', true, null],
            [PackagePermissions::ROLE_GRANT, 'same', true, true],
            [PackagePermissions::ROLE_GRANT, 'plain', true, true],
            [PackagePermissions::ROLE_GRANT, 'fresh', false, null],
        ], \array_map(self::summary(...), $changes));
        self::assertSame([true, false, false, true, true], \array_map(static fn (OperationResource $change): mixed => $change->attributes()['subtree'], $changes));
        self::assertSame(
            [$held->format(\DATE_ATOM), $held->format(\DATE_ATOM), null, null, $synced->format(\DATE_ATOM)],
            \array_map(static fn (OperationResource $change): mixed => $change->attributes()['expires_at'] ?? null, $changes),
        );
    }

    /**
     * Of the rows held live, a sync keeps as they are each but one listed with
     * a reach of its own that holds with the other; the expiry a kept row is
     * granted with is the one its live row keeps, a forever one included, else
     * the sync's. A key PHP stores as an integer is returned as a string.
     *
     * @return void
     */
    public function testASyncKeepsTheLiveRowsItsReachesLeaveAsTheyAre(): void
    {
        $later = Carbon::parse('2026-08-01 12:00:00', 'UTC');
        $sync  = Carbon::parse('2026-09-01 12:00:00', 'UTC');
        $live  = ['below' => [$later, true], 'node' => [null, false], 'plain' => [null, false], '7' => [null, true]];
        $scope = new GrantScope(new Reference('stub_tenant', 'tenant-a'), null, false);

        self::assertSame(['below', 'node', 'plain', '7'], GrantChanges::keptAsHeld($live, []));
        self::assertSame(['node', 'plain', '7'], GrantChanges::keptAsHeld($live, ['below' => $scope, 'node' => $scope, 'absent' => $scope]));
        self::assertSame(['below', 'plain'], GrantChanges::keptAsHeld($live, ['node' => new GrantScope($scope->tenant), '7' => $scope]));
        self::assertSame([], GrantChanges::keptAsHeld([], ['node' => $scope]));
        self::assertSame($later, GrantChanges::expiryOf($live, 'below', $sync));
        self::assertNull(GrantChanges::expiryOf($live, 'node', $sync));
        self::assertSame($sync, GrantChanges::expiryOf($live, 'absent', $sync));
        self::assertNull(GrantChanges::expiryOf($live, 'absent', null));
    }

    /**
     * A revocation removes the candidates the grantee holds, each with the
     * reach it holds it with; of a name it holds none of, the candidate the
     * lookup ranks first, held by no row, so the revocation asked for is still
     * decided; and a candidate named by model whether or not it is held.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevocationDecidesWhatIsHeldElseTheFirstCandidate(): void
    {
        $tenant  = self::createTenant('tenant-a');
        $user    = StubGrantee::create(['id' => 'user-1']);
        $first   = Role::create(['name' => 'editor']);
        $second  = Role::create(['name' => 'editor', ...self::ownedBy($tenant)]);
        $grantee = Reference::of($user);
        $named   = new GrantScope(Reference::of($tenant));

        $none = GrantChanges::revocations(GrantTarget::ROLE, $grantee, null, [$first, $second], $named);

        self::assertCount(1, $none);
        self::assertSame([$first->id, null, true], [$none[0][2], $none[0][3], $none[0][4]->includeSubtree]);

        self::grants()->grantRole($user, $second, tenant: $tenant, includeSubtree: false);

        $held = GrantChanges::revocations(GrantTarget::ROLE, $grantee, null, [$first, $second], $named);

        self::assertCount(1, $held);
        self::assertSame([$second->id, false, false], [$held[0][2], $held[0][3], $held[0][4]->includeSubtree]);
        self::assertEquals(Reference::of($tenant), $held[0][4]->tenant);
    }

    /**
     * Revoking everything changes every role, permission and policy the grantee
     * holds, and every boundary it has, in every scope, each under its own
     * action and in its own scope.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testEverythingNamesEveryGrantAndBoundary(): void
    {
        $tenant = self::createTenant('tenant-a');
        $user   = StubGrantee::create(['id' => 'user-1']);
        $cap    = Policy::create(['name' => 'cap', 'document' => ['statements' => [['effect' => 'allow', 'actions' => ['posts:*']]]]]);

        self::grants()->grantRole($user, Role::create(['name' => 'editor']), tenant: $tenant);
        self::grants()->grantPermission($user, Permission::create(['name' => 'posts:edit']));
        self::grants()->attachPolicy($user, Policy::create(['name' => 'audit', 'document' => ['statements' => []]]));
        BoundaryService::instance()?->set($user, $cap, $tenant);
        self::grants()->grantRole(StubGrantee::create(['id' => 'user-2']), Role::create(['name' => 'other']));

        [$changes, $grants, $boundaries] = GrantChanges::everything(Reference::of($user));

        self::assertSame([[], []], [$grants, $boundaries]);
        self::assertSame(
            [PackagePermissions::ROLE_REVOKE, PackagePermissions::PERMISSION_REVOKE, PackagePermissions::POLICY_DETACH, PackagePermissions::BOUNDARY_REMOVE],
            \array_map(static fn (OperationResource $change): string => $change->action, $changes),
        );
        self::assertEquals(Reference::of($tenant), $changes[0]->tenant);
        self::assertNull($changes[1]->tenant);
        self::assertEquals(Reference::of($tenant), $changes[3]->tenant);
        self::assertSame('cap', $changes[3]->attributes()['policy']);
        self::assertSame([[], [], []], GrantChanges::everything(new Reference('user', 'nobody')));
    }

    /**
     * The rows naming half a tenant are never among everything a grantee holds
     * in a scope: each is its own revocation, or boundary removal, decided at
     * platform scope in its application; revoking them removes them alone,
     * writes each to the log as malformed and counts them, boundaries included,
     * the cache invalidated as their events would, none dispatched.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRowsNamingHalfATenantAreDecidedAtPlatformScopeAndRevokedApart(): void
    {
        $user    = StubGrantee::create(['id' => 'user-1']);
        $grantee = Reference::of($user);
        $logger  = new RecordingLogger;
        $half    = ['authorizable_type' => $user->getMorphClass(), 'authorizable_id' => 'user-1', 'tenant_type' => null, 'tenant_id' => 'tenant-a'];
        $edit    = Permission::create(['name' => 'posts:edit']);

        $this->app?->instance('log', $logger);

        self::grants()->grantPermission($user, Permission::create(['name' => 'posts:read']));

        DB::table('authorizable_permissions')->insert(['permission_id' => $edit->id, ...$half, 'application' => 'web']);
        $deny = Policy::create(['name' => 'deny', 'document' => ['statements' => [['effect' => 'deny', 'actions' => ['posts:read']]]]]);

        DB::table('authorizable_policies')->insert(['policy_id' => $deny->id, ...$half]);
        $cap = Policy::create(['name' => 'cap', 'document' => ['statements' => []]]);

        DB::table('authorizable_boundaries')->insert(['policy_id' => $cap->id, ...$half, 'tenant_type' => 'stub_tenant', 'tenant_id' => null]);

        [$changes, $grants, $boundaries] = GrantChanges::everything($grantee);

        $malformed = GrantChanges::malformed($grantee, $grants, $boundaries);

        self::assertCount(1, $changes);
        $actions = \array_map(static fn (OperationResource $change): string => $change->action, $malformed);
        $scopes  = \array_map(static fn (OperationResource $change): ?GrantScope => $change->change?->scope, $malformed);

        self::assertSame([PackagePermissions::PERMISSION_REVOKE, PackagePermissions::POLICY_DETACH, PackagePermissions::BOUNDARY_REMOVE], $actions);
        self::assertEquals([new GrantScope(null, 'web'), GrantScope::platform(), GrantScope::platform()], $scopes);
        self::assertSame([null, null, null], \array_map(static fn (OperationResource $change): ?Reference => $change->tenant, $malformed));
        $policies = static fn (): array => \array_map(static fn (EvaluationPolicy $policy): string => $policy->name, $user->getPolicies());

        self::assertSame(['deny'], $policies());

        Event::fake([PermissionRevoked::class, BoundaryRemoved::class]);

        $revoke = static fn (Operation $operation): int => GrantChanges::revokeMalformed($grantee, $operation, $grants, $boundaries);

        self::assertSame(3, OperationScope::run(Operation::begin(), $revoke));
        self::assertSame(1, DB::table('authorizable_permissions')->where('authorizable_id', 'user-1')->count());
        self::assertSame(0, DB::table('authorizable_boundaries')->count());
        self::assertSame([], $policies());

        [, $left, $leftBoundaries] = GrantChanges::everything($grantee);

        self::assertSame([[], []], [$left, $leftBoundaries]);

        // Rows no longer there are neither counted nor written to the log.
        self::assertSame(0, OperationScope::run(Operation::begin(), $revoke));
        Event::assertNotDispatched(PermissionRevoked::class);
        Event::assertNotDispatched(BoundaryRemoved::class);
        self::assertSame(
            [
                'Authorization: removed a permission grant naming half a tenant, malformed (tenant_type=null, tenant_id=tenant-a).',
                'Authorization: removed a policy grant naming half a tenant, malformed (tenant_type=null, tenant_id=tenant-a).',
                'Authorization: removed a boundary naming half a tenant, malformed (tenant_type=stub_tenant, tenant_id=null).',
            ],
            \array_column($logger->records, 'message'),
        );
        self::assertSame(
            [
                ['grantee' => "{$grantee->type}:user-1", 'target_id' => $edit->id, 'tenant_type' => null, 'tenant_id' => 'tenant-a'],
                ['grantee' => "{$grantee->type}:user-1", 'target_id' => $deny->id, 'tenant_type' => null, 'tenant_id' => 'tenant-a'],
                ['grantee' => "{$grantee->type}:user-1", 'policy_id' => $cap->id, 'tenant_type' => 'stub_tenant', 'tenant_id' => null],
            ],
            \array_column($logger->records, 'context'),
        );

        // Revoking everything as trusted work removes them the same way, found
        // by the same reads as the rest, before the rest.
        DB::table('authorizable_permissions')->insert(['permission_id' => $edit->id, ...$half]);

        $revoke = static fn (Operation $operation): array => GrantChanges::revokeEverywhere($grantee, $operation, GrantChanges::readEverywhere($grantee, true));

        [$events, $removed] = OperationScope::run(Operation::begin(), $revoke);

        self::assertSame([PermissionRevoked::class], \array_map(\get_class(...), $events));
        self::assertSame(1, $removed);
        self::assertSame(0, DB::table('authorizable_permissions')->where('authorizable_id', 'user-1')->count());
        self::assertCount(4, $logger->records);
    }

    /**
     * Revoking everything as trusted work revokes every row of every kind and
     * every boundary, whoever granted them; revoking what was decided revokes
     * exactly those rows, each by its key in its scope, and the boundaries
     * decided, leaving a row granted since, and a row decided that is gone
     * refuses, revoking nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testEverythingIsRevokedOrExactlyWhatWasDecided(): void
    {
        $tenant    = self::createTenant('tenant-a');
        $user      = StubGrantee::create(['id' => 'user-1']);
        $grantee   = Reference::of($user);
        $cap       = Policy::create(['name' => 'cap', 'document' => ['statements' => [['effect' => 'allow', 'actions' => ['posts:*']]]]]);
        $operation = Operation::begin();

        self::grants()->grantRole($user, Role::create(['name' => 'editor']), tenant: $tenant);
        self::grants()->grantPermission($user, Permission::create(['name' => 'posts:edit']));
        BoundaryService::instance()?->set($user, $cap, $tenant);

        [$decided] = GrantChanges::everything($grantee);

        self::grants()->grantPermission($user, Permission::create(['name' => 'posts:read']), tenant: $tenant);

        $events = OperationScope::run($operation, static fn (Operation $operation): array => GrantChanges::revokeDecided($grantee, $operation, $decided));

        self::assertSame([RoleRevoked::class, PermissionRevoked::class, BoundaryRemoved::class], \array_map(\get_class(...), $events));
        self::assertSame(1, DB::table('authorizable_permissions')->where('authorizable_id', 'user-1')->count());
        self::assertSame(0, DB::table('authorizable_boundaries')->count());

        $gone = OperationResource::revoke(PackagePermissions::PERMISSION_REVOKE, $grantee, Permission::create(['name' => 'posts:delete']), GrantScope::platform());

        try {
            $decided = [...GrantChanges::everything($grantee)[0], $gone];

            OperationScope::run($operation, static fn (Operation $operation): array => GrantChanges::revokeDecided($grantee, $operation, $decided));

            self::fail('A row decided that is gone was revoked.');
        } catch (DependencyChangedException $exception) {
            self::assertStringContainsString('[authorizable_permissions]', $exception->getMessage());
        }

        self::assertSame(1, DB::table('authorizable_permissions')->where('authorizable_id', 'user-1')->count());

        BoundaryService::instance()?->set($user, $cap);

        $revoke = static fn (Operation $operation): array => GrantChanges::revokeEverywhere($grantee, $operation, GrantChanges::readEverywhere($grantee, true));

        [$everything, $removed] = OperationScope::run($operation, $revoke);

        self::assertSame([PermissionRevoked::class, BoundaryRemoved::class], \array_map(\get_class(...), $everything));
        self::assertSame(0, $removed);
        self::assertSame([[], [], []], GrantChanges::everything($grantee));
    }

    /**
     * The removal of a boundary whose policy cannot be read cannot be named, so
     * revoking everything is refused before anything is decided.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testABoundaryWhosePolicyIsGoneRefusesEverything(): void
    {
        $user = StubGrantee::create(['id' => 'user-1']);
        $cap  = Policy::create(['name' => 'cap', 'document' => ['statements' => [['effect' => 'allow', 'actions' => ['posts:*']]]]]);

        BoundaryService::instance()?->set($user, $cap);

        config()->set('authorization.models.policy', VanishedPolicy::class);

        $this->expectException(InvalidGrantTargetException::class);

        GrantChanges::everything(Reference::of($user));
    }

    /**
     * The writer of a grantee's rows records the actor given on each row it
     * writes, in the scope.
     *
     * @return void
     */
    public function testTheTableWritesInTheScopeForTheActor(): void
    {
        $role  = Role::create(['name' => 'editor']);
        $table = GrantChanges::table(GrantTarget::ROLE, new Reference('user', '1'), new Reference('admin', '9'), new GrantScope(null, 'admin', true));

        $table->grant($role->id, null);

        self::assertSame([$role->id], $table->held());
        self::assertSame([$role->id], \array_keys($table->liveRows([$role->id])));
        self::assertSame(['admin', '9'], \array_values((array) DB::table('authorizable_roles')->sole(['granted_by_type', 'granted_by_id'])));
        self::assertSame([], GrantChanges::table(GrantTarget::ROLE, new Reference('user', '1'), null, GrantScope::platform())->held());
    }

    /**
     * A model's key is read as a string, and a grantee's guard through its
     * optional hook, none without one.
     *
     * @return void
     */
    public function testReadsKeysAndGuards(): void
    {
        $role = Role::create(['name' => 'editor']);

        self::assertSame($role->id, GrantChanges::key($role));
        self::assertSame('api', GrantChanges::guard(new ApiGuardedUser));
        self::assertNull(GrantChanges::guard(new Reference('user', '1')));
        self::assertNull(GrantChanges::guard(StubGrantee::create(['id' => 'user-1'])));
    }

    /**
     * Everything the grantee holds is read with its expiry and its targets by
     * key, and a grantee model's loaded relation is cleared, a reference's left
     * alone.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testEverythingIsReadAndTheLoadedRelationCleared(): void
    {
        $user = StubGrantee::query()->create(['id' => 'reader']);
        $role = Role::query()->create(['name' => 'reader']);

        self::grants()->grantRole($user, $role);

        [[$kind, , $grants, $half, $models]] = GrantChanges::readEverywhere(Reference::of($user), true);

        self::assertSame(GrantTarget::ROLE, $kind);
        self::assertEquals([[$role->id, new GrantScope, null]], $grants);
        self::assertSame([], $half);
        self::assertSame([$role->id], \array_keys($models));

        $user->load('roles');

        GrantChanges::forgetLoaded(GrantTarget::ROLE, Reference::of($user));

        self::assertTrue($user->relationLoaded('roles'));

        GrantChanges::forgetLoaded(GrantTarget::ROLE, $user);

        self::assertFalse($user->relationLoaded('roles'));
    }

    /**
     * Return the action of the change, the name of its role, whether it only
     * narrows, and whether it changes nothing.
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  $change
     * @return array{string, mixed, bool, mixed}
     */
    private static function summary(OperationResource $change): array
    {
        $attributes = $change->attributes();

        return [$change->action, $attributes['role'] ?? null, $change->isNarrowing, $attributes['unchanged'] ?? null];
    }

    /**
     * Return the grant service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\GrantService
     */
    private static function grants(): GrantService
    {
        $service = GrantService::instance();

        self::assertNotNull($service);

        return $service;
    }
}
