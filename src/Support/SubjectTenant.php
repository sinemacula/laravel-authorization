<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use SineMacula\Laravel\Authorization\Subject;

/**
 * A subject and the tenant whose subtree it is asked about (see
 * `Services\HeldActionQuery`). The subject's own tenant and application are not
 * read.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class SubjectTenant
{
    /**
     * Create a new pair of a subject and a tenant.
     *
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     *
     * @throws \InvalidArgumentException
     */
    public function __construct(

        /** The subject asked about, its identity already loaded. */
        public Subject $subject,

        /** The tenant at the top of the subtree. */
        public Reference $tenant,
    ) {
        if ($tenant->type === '' || $tenant->id === '') {
            throw new \InvalidArgumentException('A tenant asked about has a type and a key.');
        }
    }
}
