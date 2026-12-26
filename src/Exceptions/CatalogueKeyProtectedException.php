<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when anything but `authorization:sync` would give a role a catalogue
 * key, or change or clear the one it has, or when a role with a key would stop
 * being a system role. Nothing is written.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class CatalogueKeyProtectedException extends \RuntimeException
{
    /**
     * Create a new exception instance.
     *
     * @param  string  $roleName
     */
    public function __construct(

        /** The role the change was for. */
        public readonly string $roleName,
    ) {
        parent::__construct("Role '{$roleName}' cannot be saved: only authorization:sync gives a role a catalogue key, and a role with one keeps it and stays a system role.");
    }
}
