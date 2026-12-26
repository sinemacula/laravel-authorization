<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Console\Support;

use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Config\TableNames;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Database\LiveGrants;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;
use SineMacula\Laravel\Authorization\Support\GrantLimits;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * Refuses a sync that would change a declared role's grant limits while a live
 * grant of the role, or an unexpired break-glass activation of it, breaks the
 * new ones: the sync never revokes a grant, so the application revokes them
 * first. The grants are read on the write connection under a row lock, so a
 * grant made meanwhile waits for the sync and is then weighed by the new
 * limits. A row naming half a tenant holds nothing, so it breaks nothing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class RoleLimitConflicts
{
    /** @var int How many breaking grants the refusal names. */
    private const int NAMED = 5;

    /**
     * Refuse the first change whose new limits a live grant breaks.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Console\Support\RoleChange>  $changes
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    public static function assertNone(array $changes): void
    {
        foreach ($changes as $change) {
            if ($change->row === null || !$change->changesLimits()) {
                continue;
            }

            $breaking = self::breaking($change, $change->row->id);

            if ($breaking !== []) {
                \sort($breaking);

                $named = \implode(', ', \array_slice($breaking, 0, self::NAMED)) . (\count($breaking) > self::NAMED ? ', ...' : '');

                throw new InvalidRoleCatalogueException("role {$change->definition->key}", \count($breaking) . " live grants break its new limits ({$named}); revoke them first.");
            }
        }
    }

    /**
     * Return each live grant and activation of the role the declared limits
     * refuse, as its grantee and tenant.
     *
     * @param  \SineMacula\Laravel\Authorization\Console\Support\RoleChange  $change
     * @param  string  $role
     * @return list<string>
     */
    private static function breaking(RoleChange $change, string $role): array
    {
        $definition = $change->definition;
        $breaking   = [];

        foreach (self::rows($role) as $row) {
            /** @var \stdClass $row */
            if (($row->tenant_type === null) !== ($row->tenant_id === null)) {
                continue;
            }

            $grantee = new Reference((string) $row->authorizable_type, (string) $row->authorizable_id);
            $tenant  = $row->tenant_type === null ? null : new Reference((string) $row->tenant_type, (string) $row->tenant_id);

            if (GrantLimits::refusal($definition->placement, $definition->grantees, $grantee, $tenant) === null) {
                continue;
            }

            $breaking[] = "{$grantee->type}:{$grantee->id} in " . ($tenant === null ? 'the platform' : "{$tenant->type}:{$tenant->id}");
        }

        return $breaking;
    }

    /**
     * Return the role's live grants and unexpired activations, locked.
     *
     * @param  string  $role
     * @return list<object>
     */
    private static function rows(string $role): array
    {
        $connection  = AuthorizationConnection::connection();
        $grants      = GrantTarget::ROLE->table();
        $activations = TableNames::get('break_glass');
        $columns     = ['authorizable_type', 'authorizable_id', 'tenant_type', 'tenant_id'];
        $of          = static fn (Builder $query, string $table): Builder => $query->useWritePdo()->where("{$table}.role_id", $role)->lockForUpdate();

        return [
            ...$of(LiveGrants::only($connection->table($grants), $grants), $grants)->get($columns)->all(),
            ...$of(BreakGlassActivations::unexpired($connection->table($activations), $activations), $activations)->get($columns)->all(),
        ];
    }
}
