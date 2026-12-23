<?php

declare(strict_types = 1);

namespace Tests\Fixtures\TenantTrees;

use Illuminate\Contracts\Database\Query\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\DB;
use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;

/**
 * A tenant tree read as an adjacency list: its ancestors in bulk are found by a
 * recursive query that walks parents up, over the closure table's rows of depth
 * 1.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class ParentTenantTree implements BulkTenantTree
{
    /**
     * Create a new tree over the closure table.
     *
     * @param  \Tests\Fixtures\QueryScoping\ClosureTenantTree  $tree
     */
    public function __construct(

        /** The tree the single-tenant answers come from. */
        private ClosureTenantTree $tree = new ClosureTenantTree,
    ) {}

    /**
     * Return the tenant's ancestors, nearest first.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>
     */
    #[\Override]
    public function ancestors(Reference $tenant): array
    {
        return $this->tree->ancestors($tenant);
    }

    /**
     * Determine whether the tenant is the ancestor or below it.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $ancestor
     * @return bool
     */
    #[\Override]
    public function isWithin(Reference $tenant, Reference $ancestor): bool
    {
        return $this->tree->isWithin($tenant, $ancestor);
    }

    /**
     * Return the tenant and every tenant below it.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return \Illuminate\Contracts\Database\Query\Builder
     */
    #[\Override]
    public function subtree(Reference $tenant): Builder
    {
        return $this->tree->subtree($tenant);
    }

    /**
     * Return the ancestors of the tenants the query selects, walking parents
     * up.
     *
     * @param  \Illuminate\Database\Query\Builder  $tenants
     * @return \Illuminate\Contracts\Database\Query\Builder
     */
    #[\Override]
    public function ancestorsOf(QueryBuilder $tenants): Builder
    {
        $links = ClosureTenantTree::TABLE;
        $sql   = <<<EOD
            with recursive climb (tenant_type, tenant_id, ancestor_type, ancestor_id) as (
                        select asked.tenant_type, asked.tenant_id, link.ancestor_type, link.ancestor_id
                        from ({$tenants->toSql()}) as asked
                        inner join {$links} as link on link.descendant_type = asked.tenant_type and link.descendant_id = asked.tenant_id and link.depth = 1
                        union
                        select climb.tenant_type, climb.tenant_id, link.ancestor_type, link.ancestor_id
                        from climb
                        inner join {$links} as link on link.descendant_type = climb.ancestor_type and link.descendant_id = climb.ancestor_id and link.depth = 1
                    ) select * from climb
            EOD;

        return DB::query()
            ->fromRaw("({$sql}) as climbed", $tenants->getBindings()) // @phpstan-ignore argument.type
            ->select(['tenant_type', 'tenant_id', 'ancestor_type', 'ancestor_id']);
    }
}
