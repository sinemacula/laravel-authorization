<?php

declare(strict_types = 1);

namespace Tests\Fixtures\RemovalHooks;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;

/**
 * A removal hook keeping at least one other holder of a role in each tenant, as
 * the administration guide's lock pattern does: it locks the tenant's row, then
 * reads the role's holders there with a locking read, which sees the latest
 * committed rows, and counts them in PHP.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class KeepsAHolder implements GrantRemovalHook
{
    /**
     * Create a new hook keeping a holder of the role.
     *
     * @param  string  $role
     */
    public function __construct(

        /** The key of the role a tenant always keeps a holder of. */
        private string $role,
    ) {}

    /**
     * Refuse a removal that leaves a tenant without another holder of the role.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void
    {
        $connection = DB::connection(\is_string(config('authorization.connection')) ? config('authorization.connection') : null);

        foreach ($removal->changes as $change) {
            if ($change->target->id !== $this->role || $change->tenant === null) {
                continue;
            }

            $connection->table('stub_tenants')->where('id', $change->tenant->id)->lockForUpdate()->first();

            $holders = $connection->table('authorizable_roles')
                ->where('role_id', $this->role)
                ->where('tenant_type', $change->tenant->type)
                ->where('tenant_id', $change->tenant->id)
                ->where(static fn ($query) => $query->whereNull('expires_at')->orWhere('expires_at', '>', Carbon::now('UTC')))
                ->lockForUpdate()
                ->get(['authorizable_type', 'authorizable_id']);

            $grantee = $removal->grantee;
            $others  = $holders->reject(static fn (object $row): bool => $row->authorizable_type === $grantee->type && (string) $row->authorizable_id === $grantee->id);

            if ($others->isEmpty()) {
                throw new GrantRefusedException('The tenant keeps a holder of the role.');
            }
        }
    }
}
