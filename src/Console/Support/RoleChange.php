<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Console\Support;

use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;

/**
 * One declared role, the platform row it is synced to, if there is one yet, and
 * what the sync changes in the permissions the row carries directly.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleChange
{
    /**
     * Create a new role change.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  \SineMacula\Laravel\Authorization\Models\Role|null  $row
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $grant
     * @param  list<\SineMacula\Laravel\Authorization\Models\Permission>  $revoke
     */
    public function __construct(

        /** The declaration. */
        public RoleDefinition $definition,

        /** The row with the declaration's id; null for a role to create. */
        public ?Role $row,

        /** Declared permissions the row does not carry forever, to grant. */
        public array $grant,

        /** Permissions the row carries that the declaration leaves out. */
        public array $revoke,
    ) {}

    /**
     * Determine whether the row's own columns differ from the declaration, or
     * there is no row yet.
     *
     * @return bool
     */
    public function changesRole(): bool
    {
        $row        = $this->row;
        $definition = $this->definition;

        return $row === null
            || $row->name        !== $definition->name
            || $row->rank        !== $definition->rank
            || $row->description !== $definition->description
            || $this->changesLimits();
    }

    /**
     * Determine whether the declaration limits the role otherwise than its row
     * does, no limit stored counting as any.
     *
     * @return bool
     */
    public function changesLimits(): bool
    {
        $row        = $this->row;
        $definition = $this->definition;

        return $row !== null
            && (($row->placement ?? GrantPlacement::ANY) !== $definition->placement || ($row->grantees ?? GranteeKind::ANY) !== $definition->grantees);
    }

    /**
     * Determine whether the sync writes anything for the declaration.
     *
     * @return bool
     */
    public function isChanged(): bool
    {
        return $this->changesRole() || $this->grant !== [] || $this->revoke !== [];
    }
}
