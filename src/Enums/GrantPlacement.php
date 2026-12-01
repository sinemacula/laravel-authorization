<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Enums;

/**
 * Where a declared role may be granted, by the tenant its grant is made in.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
enum GrantPlacement: string
{
    /** Anywhere. */
    case ANY = 'any';

    /** Platform-wide only, in no tenant. */
    case PLATFORM = 'platform';

    /** In a tenant only. */
    case TENANT = 'tenant';

    /** In a tenant at the top of the tenant tree only. */
    case ROOT_TENANT = 'root_tenant';
}
