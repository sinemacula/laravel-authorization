<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

/**
 * The reach and expiry of a grant in its scope.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class GrantTerms
{
    /**
     * Create new terms.
     *
     * @param  bool  $includeSubtree
     * @param  \DateTimeImmutable|null  $expiresAt
     */
    public function __construct(

        /** Whether the grant also holds in the tenants below its tenant. */
        public bool $includeSubtree,

        /** When the grant expires, in UTC, or null for never. */
        public ?\DateTimeImmutable $expiresAt,
    ) {}
}
