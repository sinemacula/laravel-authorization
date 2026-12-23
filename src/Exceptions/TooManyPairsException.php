<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when a held action query is asked about more pairs than one query
 * takes (see `Services\HeldActionQuery::MAX_PAIRS`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class TooManyPairsException extends \LengthException
{
    /**
     * Create a new exception instance.
     *
     * @param  int  $count
     * @param  int  $limit
     */
    public function __construct(int $count, int $limit)
    {
        parent::__construct("A held action query takes at most {$limit} pairs, not {$count}.");
    }
}
