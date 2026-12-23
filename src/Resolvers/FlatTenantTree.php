<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Resolvers;

use Illuminate\Contracts\Database\Query\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The default tenant tree: a flat set of tenants, none with a parent.
 *
 * A grant in a tenant applies only there, and a tenant sees only its own and
 * the platform's roles, permissions and policies.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class FlatTenantTree implements BulkTenantTree
{
    /**
     * Return no ancestors: no tenant has a parent.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>
     */
    #[\Override]
    public function ancestors(Reference $tenant): array
    {
        return [];
    }

    /**
     * Determine whether the tenant is the other: nothing is below a tenant.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $ancestor
     * @return bool
     */
    #[\Override]
    public function isWithin(Reference $tenant, Reference $ancestor): bool
    {
        return $tenant->type === $ancestor->type && $tenant->id === $ancestor->id;
    }

    /**
     * Return the tenant alone as a one-row query.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return \Illuminate\Contracts\Database\Query\Builder
     */
    #[\Override]
    public function subtree(Reference $tenant): Builder
    {
        return AuthorizationConnection::connection()->query()->selectRaw('? as tenant_type, ? as tenant_id', [$tenant->type, $tenant->id]);
    }

    /**
     * Return no rows: no tenant has a parent.
     *
     * @param  \Illuminate\Database\Query\Builder  $tenants
     * @return \Illuminate\Contracts\Database\Query\Builder
     */
    #[\Override]
    public function ancestorsOf(QueryBuilder $tenants): Builder
    {
        return $tenants->newQuery()
            ->fromSub($tenants, 'flat_tenants')
            ->select(['tenant_type', 'tenant_id', 'tenant_type as ancestor_type', 'tenant_id as ancestor_id'])
            ->whereRaw('1 = 0');
    }
}
