<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

/**
 * Thrown inside a delegated operation when something its decisions read changed
 * before it wrote (see `Administration\DependencyPins`): a row the decision
 * depends on was written, added or removed, or the tenant tree moved. Thrown
 * too, inside a trusted or delegated grant call, when what it is about to write
 * is not what its hooks were run for: a grant that now widens an identity's
 * scope with no grant hook run for it (see `Hooks\WideningPhase`), or grants
 * taken away or narrowed other than those its removal hooks saw (see
 * `Hooks\RemovalPhase`).
 *
 * A delegated operation is rolled back and tried again, up to
 * `authorization.administration.retries` times; once every try has failed, the
 * caller gets an `AuthorizationException` as `administration.conflict` instead
 * (see `Administration\ConflictRetries`). A trusted operation is tried again
 * the same way only for a change its hooks did not see (see `isUncovered()`);
 * any other conflict it meets, such as a row the trusted service relied on that
 * changed under it, is thrown on to the caller as it is. Inside a transaction
 * the application opened, a change its hooks did not see is never tried again,
 * trusted or delegated, since the try's row locks stay held there: it is thrown
 * as `TransactionConflictException`, which keeps it as the previous exception.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class DependencyChangedException extends \RuntimeException
{
    /**
     * Create the exception with its message.
     *
     * @param  string  $message
     * @param  bool  $uncovered
     * @param  \Throwable|null  $previous
     */
    private function __construct(

        // Not promoted: the message is the parent's to keep.
        string $message,

        /** Whether the call is about to write a change its hooks were not run for. */
        private readonly bool $uncovered = false,

        // Not promoted: the previous exception is the parent's to keep.
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * Return the exception of rows of the table that changed.
     *
     * @param  string  $table
     * @return self
     */
    public static function rows(string $table): self
    {
        return new self("The rows of [{$table}] a delegated decision read changed before the write.");
    }

    /**
     * Return the exception of a tenant tree that moved.
     *
     * @return self
     */
    public static function tree(): self
    {
        return new self('The tenant tree moved after a delegated decision read it, before the write.');
    }

    /**
     * Return the exception of a grant that widens an identity's scope with no
     * grant hook run for it: what the hook phase read changed before the write,
     * or, given the conflict an earlier try failed with inside the
     * application's transaction, whose row locks stay held, a hook this try may
     * not run under them.
     *
     * @param  \Throwable|null  $previous
     * @return self
     */
    public static function widening(?\Throwable $previous = null): self
    {
        return new self('A grant now widens an identity\'s scope although its grant hooks were not run for it.', true, $previous);
    }

    /**
     * Return the exception of grants taken away or narrowed other than those
     * the removal hooks were run for, or, given the conflict an earlier try
     * failed with inside the application's transaction, a hook this try may not
     * run under the locks it still holds.
     *
     * @param  \Throwable|null  $previous
     * @return self
     */
    public static function removal(?\Throwable $previous = null): self
    {
        return new self('The grants a call takes away or narrows changed after its removal hooks were run.', true, $previous);
    }

    /**
     * Determine whether the conflict is a change the call's hooks were not run
     * for, the one conflict a trusted operation is tried again for.
     *
     * @return bool
     */
    public function isUncovered(): bool
    {
        return $this->uncovered;
    }
}
