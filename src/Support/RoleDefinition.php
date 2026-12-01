<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

/**
 * One platform system role the application declares in code.
 *
 * The id is the role's identity: `authorization:sync` creates the role under it
 * and finds it by it, so a declaration renamed in code renames the row. The
 * permissions are the names of declared permissions the role carries directly,
 * each read under the role's guard, else guard-agnostic.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleDefinition
{
    /**
     * Create a new role definition.
     *
     * @param  string  $id
     * @param  string  $name
     * @param  list<string>  $permissions
     * @param  string|null  $guard
     * @param  int|null  $rank
     * @param  string|null  $description
     */
    public function __construct(

        /** The role's UUID, which never changes. */
        public string $id,

        /** Role name, checked against the package's name rules. */
        public string $name,

        /** Names of the declared permissions the role carries directly. */
        public array $permissions = [],

        /** Guard the role applies to; null for guard-agnostic. */
        public ?string $guard = null,

        /** Seniority, a smaller number more senior; null for unranked. */
        public ?int $rank = null,

        /** Human-readable description written to the `description` column. */
        public ?string $description = null,
    ) {}
}
