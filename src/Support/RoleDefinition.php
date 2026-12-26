<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;

/**
 * One platform system role the application declares in code.
 *
 * The key is the role's identity: `authorization:sync` creates the role with it
 * and finds it by it, so a declaration renamed in code renames the row, while
 * one given another key is another role. The key is never the row's id. The
 * permissions are the names of declared permissions the role carries directly,
 * each read under the role's guard, else guard-agnostic. The placement and the
 * grantees limit where the role may be granted and to whom, on every grant and
 * break-glass activation of it, trusted or delegated (see `GrantLimits`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleDefinition
{
    /**
     * Create a new role definition.
     *
     * @param  string  $key
     * @param  string  $name
     * @param  list<string>  $permissions
     * @param  string|null  $guard
     * @param  int|null  $rank
     * @param  string|null  $description
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantPlacement  $placement
     * @param  \SineMacula\Laravel\Authorization\Enums\GranteeKind  $grantees
     */
    public function __construct(

        /** The role's key, such as `platform.admin`, which never changes. */
        public string $key,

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

        /** Where the role may be granted. */
        public GrantPlacement $placement = GrantPlacement::ANY,

        /** Which grantees the role may be granted to. */
        public GranteeKind $grantees = GranteeKind::ANY,
    ) {}
}
