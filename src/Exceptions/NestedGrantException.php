<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown when a grant call a hook must see, one that widens an identity's scope
 * or takes away or narrows a grant, is made inside another management call's
 * work, such as from a model observer or a listener that call's own writes
 * fire.
 *
 * The outer call may already hold the package's locks, so the hook cannot run
 * before every lock the package takes, and is never skipped instead. Make the
 * change as a call of its own: in a transaction of the application's, before
 * any call that takes the package's locks.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class NestedGrantException extends \LogicException
{
    /**
     * Create a new exception instance.
     *
     * @param  string  $change
     */
    public function __construct(string $change = 'A grant that widens an identity\'s scope')
    {
        parent::__construct("{$change} cannot be made inside another management call, after it may have taken locks; "
            . 'make it as a call of its own, before any call that takes the package\'s locks.');
    }

    /**
     * Return the exception of a grant taken away or narrowed inside another
     * management call.
     *
     * @return self
     */
    public static function removal(): self
    {
        return new self('A grant that is taken away or narrowed');
    }
}
