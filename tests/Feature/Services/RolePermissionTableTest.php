<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Exceptions\GuardMismatchException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\Support\GrantChange;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionTable;
use Tests\Concerns\RecordsRowLocks;
use Tests\TestCase;

/**
 * Feature tests for the writer of the permissions one role carries.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RolePermissionTable::class)]
final class RolePermissionTableTest extends TestCase
{
    use RecordsRowLocks;

    /**
     * A grant attaches the permission through the role's relation, with its
     * expiry, and clears the relation the role had loaded.
     *
     * @return void
     */
    public function testAGrantAttachesThePermissionWithItsExpiry(): void
    {
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);

        self::assertCount(0, $role->permissions);
        self::assertSame(GrantOutcome::GRANTED, (new RolePermissionTable($role))->grant($permission->id, Carbon::parse('2099-01-01 12:00:00'))?->outcome);
        self::assertFalse($role->relationLoaded('permissions'));
        self::assertSame([[$role->id, $permission->id, '2099-01-01 12:00:00']], self::rows());
    }

    /**
     * A grant goes through the pivot, so a permission under another guard is
     * refused.
     *
     * @return void
     */
    public function testAGrantKeepsGuardParity(): void
    {
        $role       = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $permission = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'api']);

        $this->expectException(GuardMismatchException::class);

        (new RolePermissionTable($role))->grant($permission->id, null);
    }

    /**
     * A grant written by another transaction between the check and the
     * attachment is read back instead of raising.
     *
     * @return void
     */
    public function testAConcurrentDuplicateIsReadBack(): void
    {
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $written    = false;

        DB::listen(static function (QueryExecuted $query) use (&$written, $role, $permission): void {
            if ($written || !\str_contains($query->sql, 'exists')) {
                return;
            }

            $written = true;

            DB::table('role_permissions')->insert(['role_id' => $role->id, 'permission_id' => $permission->id]);
        });

        self::assertSame(GrantOutcome::UNCHANGED, (new RolePermissionTable($role))->grant($permission->id, null)?->outcome);
        self::assertSame([[$role->id, $permission->id, null]], self::rows());
    }

    /**
     * A grant of a permission that is gone, or to a role that is gone, attaches
     * nothing, on every driver.
     *
     * @return void
     */
    public function testAGrantWhosePermissionOrRoleIsGoneAttachesNothing(): void
    {
        $role       = Role::query()->create(['name' => 'editor']);
        $gone       = Role::query()->create(['name' => 'gone']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $deleted    = Permission::query()->create(['name' => 'posts:read']);

        DB::table('roles')->where('id', $gone->id)->delete();
        DB::table('permissions')->where('id', $deleted->id)->delete();

        self::assertNull((new RolePermissionTable($role))->grant($deleted->id, null));
        self::assertNull((new RolePermissionTable($gone))->grant($permission->id, null));
        self::assertSame([], self::rows());
    }

    /**
     * A held grant, expired or not, is read under a row lock and only its own
     * row is rewritten.
     *
     * @return void
     */
    public function testAHeldGrantIsReadUnderALockAndRewrittenAlone(): void
    {
        $role       = Role::query()->create(['name' => 'editor']);
        $other      = Role::query()->create(['name' => 'author']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $sibling    = Permission::query()->create(['name' => 'posts:read']);
        $table      = new RolePermissionTable($role);

        $table->grant($permission->id, Carbon::parse('2000-01-01 00:00:00'));
        $table->grant($sibling->id, null);
        (new RolePermissionTable($other))->grant($permission->id, null);

        $locks = $this->recordRowLocks();

        self::assertSame(GrantOutcome::REARMED, $table->grant($permission->id, Carbon::parse('2099-01-01 00:00:00'))?->outcome);
        self::assertSame([['role_permissions', [$role->id, $permission->id]]], $locks->getArrayCopy());
        self::assertEqualsCanonicalizing([
            [$role->id, $permission->id, '2099-01-01 00:00:00'],
            [$role->id, $sibling->id, null],
            [$other->id, $permission->id, null],
        ], self::rows());
    }

    /**
     * Several permissions are re-armed together, each as it would be alone: the
     * live one left as it is, the expired one written with the new expiry, and
     * the ones not held attached, in as many queries for any number of them.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testSeveralPermissionsAreReArmedTogether(): void
    {
        $role  = Role::query()->create(['name' => 'editor']);
        $table = new RolePermissionTable($role);
        $ids   = \array_map(static fn (string $name): string => Permission::query()->create(['name' => $name])->id, ['live', 'expired', 'new', 'newer', 'newest']);

        $table->grant($ids[0], null);
        $table->grant($ids[1], Carbon::parse('2000-01-01 00:00:00'));

        $role->load('permissions');

        DB::enableQueryLog();

        $changes = $table->rearmEach($ids, [$ids[0], $ids[1]], Carbon::parse('2099-01-01 12:00:00'), Carbon::now());

        self::assertCount(4, DB::getQueryLog());
        self::assertFalse($role->relationLoaded('permissions'));
        self::assertSame($ids, \array_keys($changes));
        self::assertSame(
            [GrantOutcome::UNCHANGED, GrantOutcome::REARMED, GrantOutcome::GRANTED, GrantOutcome::GRANTED, GrantOutcome::GRANTED],
            \array_map(static fn (?GrantChange $change): ?GrantOutcome => $change?->outcome, \array_values($changes)),
        );
        self::assertSame('2000-01-01 00:00:00', $changes[$ids[1]]?->previousExpiresAt?->format('Y-m-d H:i:s'));
        self::assertEqualsCanonicalizing(
            [[$role->id, $ids[0], null], ...\array_map(static fn (string $id): array => [$role->id, $id, '2099-01-01 12:00:00'], \array_slice($ids, 1))],
            self::rows(),
        );
    }

    /**
     * Permissions stored together keep guard parity: one under another guard
     * refuses them all.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testPermissionsStoredTogetherKeepGuardParity(): void
    {
        $role = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $web  = Permission::query()->create(['name' => 'posts:read', 'guard' => 'web']);
        $api  = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'api']);

        try {
            (new RolePermissionTable($role))->rearmEach([$web->id, $api->id], [], null, Carbon::now());
            self::fail('A permission under another guard was attached.');
        } catch (GuardMismatchException) {
            self::assertSame([], self::rows());
        }
    }

    /**
     * The first permission in the list that cannot be attached is the one
     * reported: one that is gone ends the call before a later one breaks guard
     * parity, and the ones before it are attached.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheFirstPermissionThatCannotBeAttachedIsReported(): void
    {
        $role = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $kept = Permission::query()->create(['name' => 'posts:read']);
        $gone = Permission::query()->create(['name' => 'posts:edit']);
        $api  = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'api']);

        DB::table('permissions')->where('id', $gone->id)->delete();

        $changes = (new RolePermissionTable($role))->rearmEach([$kept->id, $gone->id, $api->id], [], null, Carbon::now());

        self::assertSame([$kept->id, $gone->id], \array_keys($changes));
        self::assertSame(GrantOutcome::GRANTED, $changes[$kept->id]?->outcome);
        self::assertNull($changes[$gone->id]);
        self::assertSame([[$role->id, $kept->id, null]], self::rows());
    }

    /**
     * A permission read as carried but deleted meanwhile is reported before a
     * later one that breaks guard parity.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACarriedPermissionDeletedMeanwhileIsReportedFirst(): void
    {
        $role = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $gone = Permission::query()->create(['name' => 'posts:edit']);
        $api  = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'api']);

        DB::table('permissions')->where('id', $gone->id)->delete();

        self::assertSame([$gone->id => null], (new RolePermissionTable($role))->rearmEach([$gone->id, $api->id], [$gone->id], null, Carbon::now()));
    }

    /**
     * Revoking detaches exactly the permissions given from this role, and
     * nothing, without a query, given none.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRevokingDetachesOnlyThePermissionsGiven(): void
    {
        $role   = Role::query()->create(['name' => 'editor']);
        $other  = Role::query()->create(['name' => 'author']);
        $first  = Permission::query()->create(['name' => 'posts:read']);
        $second = Permission::query()->create(['name' => 'posts:edit']);
        $table  = new RolePermissionTable($role);

        $table->rearmEach([$first->id, $second->id], [], null, Carbon::now());
        (new RolePermissionTable($other))->grant($first->id, null);

        DB::enableQueryLog();

        $table->revoke([]);

        self::assertSame([], DB::getQueryLog());

        $table->revoke([$first->id]);

        self::assertEqualsCanonicalizing([[$role->id, $second->id, null], [$other->id, $first->id, null]], self::rows());
    }

    /**
     * Revoking nothing runs no query.
     *
     * @return void
     */
    public function testRevokingNothingRunsNoQuery(): void
    {
        $table = new RolePermissionTable(Role::query()->create(['name' => 'editor']));

        DB::enableQueryLog();

        $table->revoke([]);

        self::assertSame([], DB::getQueryLog());
    }

    /**
     * Return every role permission row as its role, permission and expiry.
     *
     * @return list<array{string, string, string|null}>
     */
    private static function rows(): array
    {
        /** @var list<array{string, string, string|null}> */
        return DB::table('role_permissions')
            ->get(['role_id', 'permission_id', 'expires_at'])
            ->map(static fn (object $row): array => \array_values((array) $row))
            ->all();
    }
}
