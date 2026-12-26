<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when a change expects a role at a version it is no longer at: another
 * change was made to it first, or it was deleted. Nothing is written, and the
 * call is not tried again.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class RoleVersionMismatchException extends \RuntimeException
{
    /**
     * Create a new exception instance.
     *
     * @param  string  $roleName
     * @param  int  $expected
     * @param  int|null  $actual
     */
    public function __construct(

        /** The role the change was for. */
        public readonly string $roleName,

        /** The version the caller expected. */
        public readonly int $expected,

        /** The version stored, or null when the role is gone. */
        public readonly ?int $actual,
    ) {
        parent::__construct("Role '{$roleName}' was expected at version {$expected} but " . ($actual === null ? 'no longer exists.' : "is at version {$actual}."), 412);
    }
}
