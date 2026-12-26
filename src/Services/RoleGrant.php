<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use Carbon\CarbonImmutable;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * One live grant of a role, as the role grant query lists it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleGrant
{
    /**
     * Create a new role grant.
     *
     * @param  \SineMacula\Laravel\Authorization\Services\GrantedRole  $role
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  bool  $includeSubtree
     * @param  string|null  $application
     * @param  \Carbon\CarbonImmutable|null  $expiresAt
     */
    public function __construct(

        /** The role granted. */
        public GrantedRole $role,

        /** The tenant the role was granted in, which need not own it; null for platform-wide. */
        public ?Reference $tenant,

        /** Whether the grant reaches the tenants below its tenant. */
        public bool $includeSubtree,

        /** The application the grant holds in; null for every application. */
        public ?string $application,

        /** When the grant expires, in UTC; null for never. */
        public ?CarbonImmutable $expiresAt,
    ) {}
}
