<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\UtcDateTime;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Exceptions\OrphanedRolePermissionException;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\RoleParity;

/**
 * The permissions one role carries, read and written by the role service inside
 * its transaction.
 *
 * A new grant is attached through the role's relation, so the role permission
 * pivot's guard and owner parity holds, inside a savepoint, so a concurrent
 * duplicate rolls back only the attachment and the grant is read back instead.
 * Several new grants are inserted together, once that parity is checked for
 * each. A held grant is read under a row lock and its expiry compared. A
 * permission or a role that is gone, refused by the pivot or by the foreign
 * key, attaches nothing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RolePermissionTable extends ExpiringGrants
{
    /**
     * Create a new role permission writer.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     */
    public function __construct(

        /** The role whose permissions are written. */
        private Role $role,
    ) {}

    /**
     * Detach the permissions from the role, without the pivot's model events.
     *
     * @param  list<string>  $ids
     * @return void
     */
    public function revoke(array $ids): void
    {
        if ($ids === []) {
            return;
        }

        $this->rows($ids)->delete();
    }

    /**
     * Attach the permission unless the role carries it, expired or not, and
     * report whether it was attached.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     *
     * @throws \Throwable
     */
    #[\Override]
    protected function store(string $id, ?Carbon $expiresAt): bool
    {
        if ($this->rows([$id])->exists()) {
            return false;
        }

        $this->role->unsetRelation('permissions');

        try {
            return self::inserted(AuthorizationConnection::connection(), function () use ($id, $expiresAt): bool {
                $this->role->permissions()->attach($id, ['expires_at' => $expiresAt]);

                return true;
            });
        } catch (OrphanedRolePermissionException) {
            return false;
        }
    }

    /**
     * Attach every permission, once the role is known to carry each (see
     * `RoleParity`), its row read as the pivot reads one, without the pivot's
     * model events.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     *
     * @throws \Throwable
     */
    #[\Override]
    protected function storeAll(array $ids, ?Carbon $expiresAt): bool
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Permission> $class */
        $class       = ModelClasses::get('permission');
        $permissions = $class::query()->withoutGlobalScope(TenantScope::class)->findMany($ids)->getDictionary();

        foreach ($ids as $id) {
            $permission = $permissions[$id] ?? null;

            if ($permission === null) {
                return false;
            }

            RoleParity::assertCarries($this->role, $permission);
        }

        $row = ['role_id' => $this->role->id, 'expires_at' => $expiresAt];

        $this->role->unsetRelation('permissions');

        return self::insertedAll(
            AuthorizationConnection::connection(),
            $this->role->permissions()->getTable(),
            \array_map(static fn (string $id): array => ['permission_id' => $id, ...$row], $ids),
        );
    }

    /**
     * Read the expiry of the role's grants of the permissions under a row lock,
     * leaving out any the role does not carry.
     *
     * @param  non-empty-list<string>  $ids
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange>
     */
    #[\Override]
    protected function lockedRows(array $ids): array
    {
        $held = [];

        foreach ($this->rows($ids)->lockForUpdate()->get(['permission_id', 'expires_at']) as $row) {
            /** @var array{permission_id: string, expires_at: mixed} $columns */
            $columns = (array) $row;

            $held[$columns['permission_id']] = new GrantChange(GrantOutcome::UNCHANGED, UtcDateTime::toUtc($columns['expires_at']));
        }

        return $held;
    }

    /**
     * Write the new expiry to the role's grants of the permissions.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return void
     */
    #[\Override]
    protected function writeExpiry(array $ids, ?Carbon $expiresAt): void
    {
        $this->rows($ids)->update(['expires_at' => $expiresAt]);
    }

    /**
     * Query the role's grants of the permissions, expired or not.
     *
     * @param  list<string>  $ids
     * @return \Illuminate\Database\Query\Builder
     */
    private function rows(array $ids): Builder
    {
        return $this->role->permissions()->newPivotQuery()->whereIn('permission_id', $ids);
    }
}
