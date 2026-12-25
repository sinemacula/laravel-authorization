<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

use SineMacula\Laravel\Authorization\Database\DisplayName;

/**
 * Thrown when a role is given a display name that is not one line of text
 * within the length allowed (see `Database\DisplayName`).
 *
 * The message leaves the name out, since it can hold the very characters that
 * would garble it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class InvalidDisplayNameException extends \RuntimeException
{
    /**
     * Create a new exception instance.
     */
    public function __construct()
    {
        parent::__construct(
            'Invalid display name: it must be one line of UTF-8 text without control or text direction characters, at most ' . DisplayName::MAX_LENGTH . ' characters.',
            422,
        );
    }
}
