<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Database;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;

/**
 * The common table expressions of one statement, in the order they are added,
 * each able to read those before it, since the query builder writes none.
 *
 * Every body is a query of the builder, so its identifiers are wrapped and its
 * values bound by it; a table of the set is read by its name, as any table is.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class CommonTables
{
    /** @var list<string> The expressions, composed. */
    private array $expressions = [];

    /** @var list<mixed> The bindings of the expressions, in order. */
    private array $bindings = [];

    /**
     * Create a new, empty set.
     *
     * @param  \Illuminate\Database\Connection  $connection
     */
    public function __construct(

        /** The connection the statement runs on. */
        private readonly Connection $connection,
    ) {}

    /**
     * Add the table as the union of the queries, each row once. The last query
     * of a recursive table may read the table itself.
     *
     * @param  string  $name
     * @param  list<string>  $columns
     * @param  \Illuminate\Database\Query\Builder  ...$queries
     * @return self
     */
    public function add(string $name, array $columns, Builder ...$queries): self
    {
        $grammar = $this->connection->getQueryGrammar();
        $bodies  = \implode(' union ', \array_map(static fn (Builder $query): string => $query->toSql(), $queries));

        $this->expressions[] = $grammar->wrapTable($name) . ' (' . $grammar->columnize($columns) . ') as (' . $bodies . ')';

        \array_push($this->bindings, ...\array_merge(...\array_map(static fn (Builder $query): array => $query->getBindings(), $queries)));

        return $this;
    }

    /**
     * Return the statement selecting the union of the queries, each row once,
     * over the tables, with its bindings.
     *
     * @param  \Illuminate\Database\Query\Builder  ...$queries
     * @return array{0: string, 1: list<mixed>}
     */
    public function select(Builder ...$queries): array
    {
        $bodies = \implode(' union ', \array_map(static fn (Builder $query): string => $query->toSql(), $queries));

        return [
            'with recursive ' . \implode(', ', $this->expressions) . ' ' . $bodies,
            [...$this->bindings, ...\array_merge(...\array_map(static fn (Builder $query): array => $query->getBindings(), $queries))],
        ];
    }
}
