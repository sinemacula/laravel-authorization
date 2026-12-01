<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Support\Carbon;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Events\Role\PermissionExpiryChanged;
use SineMacula\Laravel\Authorization\Events\Role\PermissionGranted;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\Support\GrantChange;
use SineMacula\Laravel\Authorization\Services\Support\RolePermissionEvents;
use SineMacula\Laravel\Authorization\Support\Operation;
use Tests\TestCase;

/**
 * Feature tests for `RolePermissionEvents`, the events a change to a role's
 * permissions dispatches.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RolePermissionEvents::class)]
final class RolePermissionEventsTest extends TestCase
{
    /**
     * An unchanged grant dispatches nothing, a new one the granted event, and a
     * re-armed one the expiry change too, each in UTC.
     *
     * @return void
     */
    public function testAGrantDispatchesWhatItChanged(): void
    {
        $operation  = Operation::begin();
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $expiresAt  = Carbon::parse('2099-01-01 12:00:00', 'Europe/Paris');
        $events     = static fn (GrantChange $change): array => RolePermissionEvents::granted($operation, $role, $permission, $change, $expiresAt);

        self::assertSame([], $events(new GrantChange(GrantOutcome::UNCHANGED)));

        [$granted] = $events(new GrantChange(GrantOutcome::GRANTED));

        self::assertInstanceOf(PermissionGranted::class, $granted);
        self::assertSame([$operation, 'editor', 'posts:edit'], [$granted->operation, $granted->roleName, $granted->permissionName]);
        self::assertSame('2099-01-01 11:00:00', $granted->expiresAt?->format('Y-m-d H:i:s'));
        self::assertSame($role->id, $granted->role->id);
        self::assertSame($permission->id, $granted->permission->id);
        self::assertNull($granted->tenant);

        [$rearmed, $changed] = $events(new GrantChange(GrantOutcome::REARMED, Carbon::parse('2000-01-01 00:00:00', 'UTC')));

        self::assertInstanceOf(PermissionGranted::class, $rearmed);
        self::assertInstanceOf(PermissionExpiryChanged::class, $changed);
        self::assertSame(['2000-01-01 00:00:00', '2099-01-01 11:00:00'], [$changed->previousExpiresAt?->format('Y-m-d H:i:s'), $changed->expiresAt?->format('Y-m-d H:i:s')]);
    }

    /**
     * A revocation names the role, the permission and the operation.
     *
     * @return void
     */
    public function testARevocationNamesTheRoleAndThePermission(): void
    {
        $operation  = Operation::begin();
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $revoked    = RolePermissionEvents::revoked($operation, $role, $permission);

        self::assertSame([$operation, 'editor', 'posts:edit'], [$revoked->operation, $revoked->roleName, $revoked->permissionName]);
        self::assertSame([$role->id, $permission->id, null], [$revoked->role->id, $revoked->permission->id, $revoked->tenant]);
    }
}
