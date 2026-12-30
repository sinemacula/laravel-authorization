<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Support\OperationScope;

/**
 * What the decisions of one delegated operation read alike, each read once
 * while its changes are decided (see `ActingContext::authorizeIn()`): deciding
 * writes nothing, what the first read pins stays pinned (see `DependencyPins`),
 * and nothing is kept once every change is decided. Outside that, every read is
 * made afresh.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class SharedReads
{
    /** @var array<string, mixed>|null What was read so far, by its question; null unless the changes are being decided. */
    private ?array $answers = null;

    /**
     * Run the callback, which decides the operation's changes, sharing what the
     * decisions read alike until it ends.
     *
     * @param  \Closure(): void  $decide
     * @return void
     */
    public function during(\Closure $decide): void
    {
        $this->answers = [];

        try {
            $decide();
        } finally {
            $this->answers = null;
        }
    }

    /**
     * Return the answer to the question, as the operation being decided read it
     * already, or else as the callback reads it.
     *
     * @template TAnswer
     *
     * @param  non-empty-list<mixed>  $question
     * @param  \Closure(): TAnswer  $read
     * @return TAnswer
     */
    public static function once(array $question, \Closure $read): mixed
    {
        $shared = OperationScope::pins()?->shared;

        if ($shared?->answers === null) {
            return $read();
        }

        $key = \serialize($question);

        if (!\array_key_exists($key, $shared->answers)) {
            $shared->answers[$key] = $read();
        }

        return $shared->answers[$key];
    }

    /**
     * Return the rows of the query, which names every column it selects, as
     * `once()` returns an answer: asked again with the same bindings on the
     * same connection, they are not read again.
     *
     * @template TRows
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  \Closure(): TRows  $read
     * @return TRows
     */
    public static function rows(Builder $query, \Closure $read): mixed
    {
        $connection = $query->getConnection();

        return self::once([\spl_object_id($connection), $query->toSql(), $connection->prepareBindings($query->getBindings())], $read);
    }
}
