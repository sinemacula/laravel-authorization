<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Events\Role\PermissionGranted;
use SineMacula\Laravel\Authorization\Events\Role\Updated as RoleUpdated;
use SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Services\Support\RoleVersions;
use Tests\Concerns\ActsAsAdministrator;
use Tests\Concerns\AssertsDelegatedRefusals;
use Tests\Concerns\RacesAnotherSession;
use Tests\Concerns\ReadsDispatchedEvents;
use Tests\Concerns\RecordsRowLocks;
use Tests\Concerns\ReportsEveryDecision;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for the version of a role's definition: what raises it, and how
 * a change that expects another version is refused.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(RoleVersions::class)]
final class RoleVersionsTest extends TestCase
{
    use ActsAsAdministrator, AssertsDelegatedRefusals, RacesAnotherSession, ReadsDispatchedEvents, RecordsRowLocks, ReportsEveryDecision;

    /** @var list<string> The tests that race another session, run outside the test's transaction on MySQL and PostgreSQL. */
    private const array RACED = [
        'testAGrantOfARoleBeingDeletedWaitsForTheDelete',
        'testARenewalOfAGrantWaitsForTheDelete',
        'testAChangeToTheSameRolesPermissionsWaitsBeforeItWrites',
    ];

    /**
     * Report every decision, so a refusal can be read.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->reportEveryDecision();
    }

    /**
     * A model read before another change is given the version stored, one above
     * the other's, never one repeated.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAStaleModelNeverRepeatsAVersion(): void
    {
        $role  = self::service()->create('editor');
        $stale = Role::query()->findOrFail($role->id);

        self::service()->describe($role, 'Edits');
        self::service()->rename($stale, 'writer');

        self::assertSame([2, 3, 3], [$role->version, $stale->version, self::stored($role)]);
    }

    /**
     * Giving the role to someone, or taking it away, leaves its version.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGrantOfTheRoleLeavesItsVersion(): void
    {
        $role = self::service()->create('editor');
        $user = StubGrantee::query()->create(['id' => 'user']);

        app(GrantService::class)->grantRole($user, $role);
        app(GrantService::class)->revokeRole($user, $role);

        self::assertSame(1, self::stored($role));
    }

    /**
     * A sync writes the role's row once, however many permissions it changes.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASyncWritesTheRoleOnce(): void
    {
        $role  = self::service()->create('editor');
        $names = \array_map(static fn (int $index): string => "posts:action-{$index}", \range(1, 20));

        foreach ($names as $name) {
            Permission::query()->create(['name' => $name]);
        }

        self::service()->syncPermissions($role, \array_slice($names, 0, 10));

        DB::enableQueryLog();

        self::service()->syncPermissions($role, \array_slice($names, 10));

        $writes = \array_filter(\array_column(DB::getQueryLog(), 'query'), static fn (string $sql): bool => \preg_match('/^update [`"]roles[`"]/', $sql) === 1);

        self::assertCount(1, $writes);
        self::assertSame(3, self::stored($role));
    }

    /**
     * The event of an update leaves the version out of what changed.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheVersionIsNotReportedAsAChange(): void
    {
        $role = self::service()->create('editor');

        Event::fake([RoleUpdated::class]);

        self::service()->rename($role, 'writer');

        $changes = \array_map(static fn (RoleUpdated $event): array => $event->changes, self::dispatchedEvents(RoleUpdated::class));

        self::assertSame([['before' => ['name' => 'editor'], 'after' => ['name' => 'writer']]], $changes);
    }

    /**
     * A change expecting a version of a role deleted meanwhile is refused; with
     * none expected, the model keeps the version it has.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChangeExpectingAVersionOfADeletedRoleIsRefused(): void
    {
        $role = self::service()->create('editor');

        DB::table('roles')->delete();

        RoleVersions::lock($role, null);

        self::assertSame(1, $role->version);

        try {
            self::service()->rename($role, 'writer', expectedVersion: 1);
            self::fail('The rename was not refused.');
        } catch (RoleVersionMismatchException $exception) {
            self::assertNull($exception->actual);
        }
    }

    /**
     * An edit of several calls hands each the version the one before left.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnEditOfSeveralCallsHandsTheVersionOn(): void
    {
        $role  = self::service()->create('editor');
        $admin = self::administrator(['*']);

        Permission::query()->create(['name' => 'posts:read']);

        DB::transaction(static function () use ($role, $admin): void {
            self::service()->rename($role, 'writer', $admin, 1);
            self::service()->syncPermissions($role, ['posts:read'], null, $admin, $role->version);
            self::service()->describe($role, 'Writes', $admin, $role->version);
        });

        self::assertSame([4, 4], [$role->version, self::stored($role)]);
    }

    /**
     * An actor that may not make the change is refused as such, whatever
     * version it expects.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheDecisionComesBeforeTheVersion(): void
    {
        $role = self::service()->create('editor');
        $none = ActingContext::for(StubGrantee::query()->create(['id' => 'nobody']));

        Permission::query()->create(['name' => 'posts:read']);

        self::assertDelegatedRefusal(DecisionReason::NO_MATCH, static fn (): Role => self::service()->rename($role, 'writer', $none, 9));
        self::assertDelegatedRefusal(DecisionReason::NO_MATCH, static fn (): GrantOutcome => self::service()->grantPermission($role, 'posts:read', null, $none, 9));
    }

    /**
     * A delete holds the role's row under an exclusive lock when `deleting`
     * fires, trusted or delegated.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADeleteLocksTheRoleBeforeItsObserversRun(): void
    {
        $locks = $this->recordRowLocks();
        $seen  = [];

        Role::deleting(static function (Role $role) use ($locks, &$seen): void {
            $seen[] = \in_array(['roles', [$role->id]], $locks->getArrayCopy(), true);
        });

        self::service()->delete(self::service()->create('editor'));
        self::service()->delete(self::service()->create('author'), self::administrator(), 1);

        self::assertSame([true, true], $seen);
    }

    /**
     * A grant of the role on another session waits once the delete has locked
     * the role, before `deleting` fires.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGrantOfARoleBeingDeletedWaitsForTheDelete(): void
    {
        $this->raceOrSkip(['authorizable_roles', 'roles', 'stub_grantees'], static function (): void {
            $role = self::service()->create('editor');
            $user = StubGrantee::query()->create(['id' => 'user']);

            self::assertWaits(
                'select',
                'roles',
                static fn () => self::service()->delete($role, expectedVersion: 1),
                static fn (): GrantOutcome => app(GrantService::class)->grantRole($user, $role),
            );
        });
    }

    /**
     * A renewal of an expired grant waits for the delete as a new grant does.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARenewalOfAGrantWaitsForTheDelete(): void
    {
        $this->raceOrSkip(['authorizable_roles', 'roles', 'stub_grantees'], static function (): void {
            $role = self::service()->create('editor');
            $user = StubGrantee::query()->create(['id' => 'user']);

            app(GrantService::class)->grantRole($user, $role);

            DB::table('authorizable_roles')->update(['expires_at' => '2000-01-01 00:00:00']);

            self::assertWaits(
                'select',
                'roles',
                static fn () => self::service()->delete($role),
                static fn (): GrantOutcome => app(GrantService::class)->grantRole($user, $role),
            );
        });
    }

    /**
     * A change to the role's permissions waits for another before it writes
     * anything, so the two never deadlock over the role's row.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAChangeToTheSameRolesPermissionsWaitsBeforeItWrites(): void
    {
        $this->raceOrSkip(['role_permissions', 'permissions', 'roles'], static function (): void {
            $role = self::service()->create('editor');
            $read = Permission::query()->create(['name' => 'posts:read']);
            $edit = Permission::query()->create(['name' => 'posts:edit']);

            Event::fake([PermissionGranted::class]);

            $written = null;

            self::assertWaits(
                'insert',
                'role_permissions',
                static fn (): GrantOutcome => self::service()->grantPermission($role, $read),
                static function (Connection $other) use ($role, $edit, &$written): void {
                    $other->enableQueryLog();

                    try {
                        self::service()->grantPermission($role, $edit);
                    } finally {
                        $written = \array_filter(\array_column($other->getQueryLog(), 'query'), static fn (string $sql): bool => \str_starts_with($sql, 'insert'));
                    }
                },
            );

            self::assertSame([], $written);
        });
    }

    /**
     * Run the races outside the test's transaction, so a call sees what another
     * session commits; SQLite, which skips them, keeps its transaction.
     *
     * @return list<string|null>
     */
    #[\Override]
    protected function connectionsToTransact(): array
    {
        $isRaced = \in_array($this->name(), self::RACED, true) && DB::connection()->getDriverName() !== 'sqlite';

        /** @var list<string|null> $connections */
        $connections = parent::connectionsToTransact();

        return $isRaced ? [] : $connections;
    }

    /**
     * Return the version stored for the role, or null when it is gone.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|string  $role
     * @return int|null
     */
    private static function stored(Role|string $role): ?int
    {
        return Role::query()->find($role instanceof Role ? $role->id : $role)?->version;
    }

    /**
     * Return the role service.
     *
     * @return \SineMacula\Laravel\Authorization\Services\RoleService
     */
    private static function service(): RoleService
    {
        return app(RoleService::class);
    }
}
