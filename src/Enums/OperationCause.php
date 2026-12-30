<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Enums;

/**
 * What an operation followed from, when the package made it as a consequence of
 * something else. It says why the change was made, never who meant it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
enum OperationCause: string
{
    /** The grantee, a role included, was deleted for good, and what it held went with it. */
    case GRANTEE_DELETED = 'grantee_deleted';
}
