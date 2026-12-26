<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The role a role grant gives, as the role grant query reads it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class GrantedRole
{
    /**
     * Create a new granted role.
     *
     * @param  string  $id
     * @param  string  $name
     * @param  string|null  $displayName
     * @param  string|null  $guard
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  string|null  $catalogueKey
     */
    public function __construct(

        /** The role's id. */
        public string $id,

        /** The role's name. */
        public string $name,

        /** The name the role is shown under; null for none. */
        public ?string $displayName,

        /** The guard the role belongs to; null for every guard. */
        public ?string $guard,

        /** The tenant that owns the role; null for the platform. */
        public ?Reference $tenant,

        /** The key a declared role is identified by; null for any other role. */
        public ?string $catalogueKey = null,
    ) {}
}
