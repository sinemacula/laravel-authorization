<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when a role grant query is asked about more grantees than one query
 * takes (see `Services\RoleGrantQuery::MAX_GRANTEES`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class TooManyGranteesException extends \LengthException
{
    /**
     * Create a new exception instance.
     *
     * @param  int  $count
     * @param  int  $limit
     */
    public function __construct(int $count, int $limit)
    {
        parent::__construct("A role grant query takes at most {$limit} grantees, not {$count}.");
    }
}
