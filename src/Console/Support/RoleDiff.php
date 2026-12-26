<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Console\Support;

use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;

/**
 * The difference between the declared roles and the platform's roles.
 *
 * - `add`: declared, with no row of its key.
 * - `update`: declared, with a row whose name, rank, description, grant limits
 *   or direct permissions differ.
 * - `undeclared`: a platform system role no provider declares; reported and
 *   never changed, since the sync cannot tell one declared once from one made
 *   by hand.
 * - `unchanged`: declared, with a row that already matches.
 *
 * @phpstan-type RoleEntry array{
 *     action: string, key: string|null, id: string|null, name: string, guard: string|null, rank: int|null, description: string|null,
 *     placement: string, grantees: string, grant: list<string>, revoke: list<string>
 * }
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleDiff
{
    /** @var list<string> Every action a role can be listed with, in order. */
    public const array ACTIONS = ['add', 'update', 'undeclared', 'unchanged'];

    /**
     * Create a new role diff.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Console\Support\RoleChange>  $add
     * @param  list<\SineMacula\Laravel\Authorization\Console\Support\RoleChange>  $update
     * @param  list<\SineMacula\Laravel\Authorization\Models\Role>  $undeclared
     * @param  list<\SineMacula\Laravel\Authorization\Console\Support\RoleChange>  $unchanged
     */
    public function __construct(

        /** Declared roles with no row, to create. */
        public array $add = [],

        /** Declared roles whose row differs, to update. */
        public array $update = [],

        /** Platform system roles no provider declares; never changed. */
        public array $undeclared = [],

        /** Declared roles whose row already matches. */
        public array $unchanged = [],
    ) {}

    /**
     * List every role of the diff with its action, in the order the actions are
     * listed.
     *
     * @return list<RoleEntry>
     */
    public function entries(): array
    {
        return [
            ...\array_map(static fn (RoleChange $change): array => self::entry('add', $change), $this->add),
            ...\array_map(static fn (RoleChange $change): array => self::entry('update', $change), $this->update),
            ...\array_map(static fn (Role $row): array => self::entry('undeclared', $row), $this->undeclared),
            ...\array_map(static fn (RoleChange $change): array => self::entry('unchanged', $change), $this->unchanged),
        ];
    }

    /**
     * Count the roles of each action, every action included.
     *
     * @return array<string, int>
     */
    public function summary(): array
    {
        return \array_combine(self::ACTIONS, [\count($this->add), \count($this->update), \count($this->undeclared), \count($this->unchanged)]);
    }

    /**
     * Describe a declared role, or an undeclared row, with the given action.
     *
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Console\Support\RoleChange|\SineMacula\Laravel\Authorization\Models\Role  $role
     * @return RoleEntry
     */
    private static function entry(string $action, Role|RoleChange $role): array
    {
        $described = $role instanceof RoleChange ? $role->definition : $role;
        $row       = $role instanceof RoleChange ? $role->row : $role;

        return [
            'action'      => $action,
            'key'         => $role instanceof RoleChange ? $role->definition->key : $role->catalogue_key,
            'id'          => $row?->id,
            'name'        => $described->name,
            'guard'       => $described->guard,
            'rank'        => $described->rank,
            'description' => $described->description,
            'placement'   => ($described->placement ?? GrantPlacement::ANY)->value,
            'grantees'    => ($described->grantees ?? GranteeKind::ANY)->value,
            'grant'       => $role instanceof RoleChange ? \array_map(static fn (PermissionDefinition $permission): string => $permission->name, $role->grant) : [],
            'revoke'      => $role instanceof RoleChange ? \array_map(static fn (Permission $permission): string => $permission->name, $role->revoke) : [],
        ];
    }
}
