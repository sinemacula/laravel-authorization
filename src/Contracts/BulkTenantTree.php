<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Contracts;

use Illuminate\Contracts\Database\Query\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;

/**
 * Bulk tenant tree contract.
 *
 * An optional addition to `TenantTree` for a tree that can answer the ancestors
 * of many tenants in one query. The held action query
 * (`Services\HeldActionQuery`) needs it, and refuses a tree without it rather
 * than ask about each tenant on its own; nothing else reads it. The shipped
 * flat tree implements it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface BulkTenantTree extends TenantTree
{
    /**
     * Return the ancestors of the tenants the query selects, as a query of
     * `tenant_type`, `tenant_id`, `ancestor_type` and `ancestor_id`: one row
     * for each tenant and each of its ancestors, exactly those `ancestors()`
     * lists, in any order, every column in its string form, the tenant itself
     * left out.
     *
     * The query given selects `tenant_type` and `tenant_id`, and may name
     * tenants the tree does not hold, which have no ancestors. Nest it, by
     * `joinSub()` or `fromSub()` say, and never run it: it can read a common
     * table expression of the query the answer is nested in. The answer must be
     * a query on the package's connection (`authorization.connection`), and
     * building it must run no query.
     *
     * @param  \Illuminate\Database\Query\Builder  $tenants
     * @return \Illuminate\Contracts\Database\Query\Builder
     */
    public function ancestorsOf(QueryBuilder $tenants): Builder;
}
