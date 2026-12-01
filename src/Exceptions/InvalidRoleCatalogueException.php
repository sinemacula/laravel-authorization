<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when the roles the application declares in code cannot be synced: a
 * declaration that breaks the rules, or one the stored roles conflict with. The
 * message names the provider at fault, or the role's id.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class InvalidRoleCatalogueException extends \RuntimeException
{
    /**
     * Create a new exception instance.
     *
     * @param  string  $source
     * @param  string  $reason
     */
    public function __construct(string $source, string $reason)
    {
        parent::__construct("Invalid role declared by {$source}: {$reason}", 500);
    }
}
