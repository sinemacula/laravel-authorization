<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use SineMacula\Laravel\Authorization\Database\UtcDateTime;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Events\Role\PermissionExpiryChanged;
use SineMacula\Laravel\Authorization\Events\Role\PermissionGranted;
use SineMacula\Laravel\Authorization\Events\Role\PermissionRevoked;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The events a change to the permissions a role carries dispatches.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RolePermissionEvents
{
    /**
     * Build the events a grant of a permission to the role dispatches: none
     * when it changed nothing, the granted event for a new grant, and also the
     * expiry-changed event for a re-armed grant or a changed expiry.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Permission  $permission
     * @param  \SineMacula\Laravel\Authorization\Services\Support\GrantChange  $change
     * @param  \DateTimeInterface|null  $expiresAt
     * @return list<\SineMacula\Laravel\Authorization\Events\Role\PermissionExpiryChanged|\SineMacula\Laravel\Authorization\Events\Role\PermissionGranted>
     */
    public static function granted(Operation $operation, Role $role, Permission $permission, GrantChange $change, ?\DateTimeInterface $expiresAt): array
    {
        $grant     = [$operation, Reference::of($role), $role->name, Reference::of($permission), $permission->name, Reference::tenantOf($role)];
        $expiresAt = UtcDateTime::toUtc($expiresAt)?->toImmutable();
        $granted   = new PermissionGranted(...[...$grant, $expiresAt]);

        return match ($change->outcome) {
            GrantOutcome::UNCHANGED => [],
            GrantOutcome::GRANTED   => [$granted],
            default                 => [$granted, new PermissionExpiryChanged(...[...$grant, $change->previousExpiresAt?->toImmutable(), $expiresAt])],
        };
    }

    /**
     * Build the event the revocation of a permission from the role dispatches.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  \SineMacula\Laravel\Authorization\Models\Permission  $permission
     * @return \SineMacula\Laravel\Authorization\Events\Role\PermissionRevoked
     */
    public static function revoked(Operation $operation, Role $role, Permission $permission): PermissionRevoked
    {
        return new PermissionRevoked($operation, Reference::of($role), $role->name, Reference::of($permission), $permission->name, Reference::tenantOf($role));
    }
}
