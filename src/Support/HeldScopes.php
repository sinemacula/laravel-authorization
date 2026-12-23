<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Database\ComposedExpression;
use SineMacula\Laravel\Authorization\Database\ExactReferences;

/**
 * How the statements of `HeldRoutes` write and compare the scopes on a route.
 *
 * Each part of a route holds in one tenant or in a subtree. In a tree any two
 * such scopes are apart or one lies within the other, so all of them share a
 * tenant exactly when every two of them do. Only the ancestors of the tenants
 * the routes name are therefore read, never a subtree.
 *
 * The platform is written as an empty type and key; a row naming half a tenant
 * is left out, as it holds nowhere.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class HeldScopes
{
    /**
     * Create the scopes of the connection's statements.
     *
     * @param  \Illuminate\Database\Connection  $connection
     */
    public function __construct(

        /** The connection the statements run on. */
        private Connection $connection,
    ) {}

    /**
     * Return the tenant columns of a row, empty where the row names none.
     *
     * @param  string  $table
     * @return list<\Illuminate\Contracts\Database\Query\Expression>
     */
    public function tenant(string $table): array
    {
        $grammar = $this->connection->getQueryGrammar();

        return \array_map(
            static fn (string $column): ComposedExpression => new ComposedExpression('coalesce(' . $grammar->wrap($table . '.' . $column) . ', \'\')'),
            ['tenant_type', 'tenant_id'],
        );
    }

    /**
     * Return the columns of the scope of a grant row: its tenant, its reach and
     * its application.
     *
     * @param  string  $table
     * @return list<\Illuminate\Contracts\Database\Query\Expression|string>
     */
    public function scope(string $table): array
    {
        $reaches = $this->connection->getQueryGrammar()->wrap($table . '.include_subtree');

        return [...$this->tenant($table), new ComposedExpression("case when {$reaches} then 1 else 0 end"), $table . '.application'];
    }

    /**
     * Return the condition that a row of the table names a whole tenant or
     * none, never half of one or one without a type, which is how the platform
     * is written.
     *
     * @param  string  $table
     * @return \Closure(\Illuminate\Database\Query\Builder): void
     */
    public static function isWhole(string $table): \Closure
    {
        $tenant = [$table . '.tenant_type', $table . '.tenant_id'];

        return static function (Builder $row) use ($tenant): void {
            $row->whereNull($tenant)->orWhere(static fn (Builder $named): Builder => $named->whereNotNull($tenant)->where($tenant[0], '<>', ''));
        };
    }

    /**
     * Return the ancestors of the named tenants, the tree's query nested whole.
     *
     * MySQL indexes them only as a distinct table whose columns have the
     * collation they are compared in and fit one key together, so they are read
     * as the package's tables store a tenant.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\BulkTenantTree  $tree
     * @return \Illuminate\Database\Query\Builder
     *
     * @throws \UnexpectedValueException
     */
    public function above(BulkTenantTree $tree): Builder
    {
        $named   = $this->connection->table('held_named')->select(['tenant_type', 'tenant_id']);
        $columns = ['tenant_type', 'tenant_id', 'ancestor_type', 'ancestor_id'];
        $stored  = $this->connection->getDriverName() === 'mysql'
            ? fn (string $column): ComposedExpression => new ComposedExpression(\sprintf(
                'coalesce(cast(%s as char(%d) character set %s) collate %s, \'\')',
                $this->connection->getQueryGrammar()->wrap($column),
                Reference::MAX_BYTES,
                ExactReferences::CHARSET,
                ExactReferences::COLLATION,
            ))
            : static fn (string $column): string => $column;

        return $this->connection->query()
            ->fromSub(GrantRoots::nestable($tree->ancestorsOf($named), 'ancestors'), 'held_tree')
            ->whereNotNull($columns)
            ->select(\array_map($stored, $columns))
            ->distinct();
    }

    /**
     * Limit the query to the rows where the two scopes of every couple meet.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  array{0: array{0: string, 1: string}, 1: array{0: string, 1: string}}  ...$couples
     * @return \Illuminate\Database\Query\Builder
     */
    public function together(Builder $query, array ...$couples): Builder
    {
        foreach ($couples as [$one, $other]) {
            $query->whereRaw($this->meets($one, $other));
        }

        return $query;
    }

    /**
     * Return the condition two scopes meet when some tenant is in both: either
     * is the platform, both name one tenant, or one reaches below its tenant
     * and the other's is below it. Each scope is the prefix of its type and key
     * columns and whether it reaches below.
     *
     * The ancestors are asked by an uncorrelated list, which every database
     * hashes or indexes once (see `above()`).
     *
     * @param  array{0: string, 1: string}  $one
     * @param  array{0: string, 1: string}  $other
     * @return \SineMacula\Laravel\Authorization\Database\ComposedExpression
     */
    private function meets(array $one, array $other): ComposedExpression
    {
        $grammar = $this->connection->getQueryGrammar();
        $above   = $this->connection->table('held_above')->select(['tenant_type', 'tenant_id', 'ancestor_type', 'ancestor_id'])->toSql();

        [[$first, $firstReaches], [$second, $secondReaches]] = [$one, $other];
        [$firstType, $firstId, $secondType, $secondId]       = \array_map($grammar->wrap(...), ["{$first}_type", "{$first}_id", "{$second}_type", "{$second}_id"]);
        [$firstReaches, $secondReaches]                      = \array_map(
            static fn (string $reaches): string => $reaches === '1' ? $reaches : $grammar->wrap($reaches),
            [$firstReaches, $secondReaches],
        );

        return new ComposedExpression("({$firstType} = '' or {$secondType} = ''"
            . " or ({$firstType} = {$secondType} and {$firstId} = {$secondId})"
            . " or ({$firstReaches} = 1 and ({$secondType}, {$secondId}, {$firstType}, {$firstId}) in ({$above}))"
            . " or ({$secondReaches} = 1 and ({$firstType}, {$firstId}, {$secondType}, {$secondId}) in ({$above})))");
    }
}
