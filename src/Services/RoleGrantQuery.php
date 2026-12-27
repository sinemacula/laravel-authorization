<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Config\TableNames;
use SineMacula\Laravel\Authorization\Contracts\AuthorizableTenant;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\LiveGrants;
use SineMacula\Laravel\Authorization\Database\UtcDateTime;
use SineMacula\Laravel\Authorization\Diagnostics\PackageState;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException;
use SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Support\GrantRoots;
use SineMacula\Laravel\Authorization\Support\HeldScopes;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Lists the live role grants of many grantees at once, for a trusted screen
 * such as a page of members.
 *
 * A grant is a stored row naming the grantee. Not listed are a break-glass
 * activation, a permission or policy held directly, a role inherited through a
 * parent role and a grant to the grantee's identity. The grants of an inactive
 * grantee are, and so is a grant of a role its tenant cannot see, which no
 * check there counts.
 *
 * This is a trusted service, not an endpoint for users: it decides nothing, and
 * its caller authorizes who may see the answer.
 *
 * Every grant is read in one query on the write connection, however many
 * grantees and grants there are and however deep the tree, plus the tree's own
 * read of the one tenant's ancestors.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @phpstan-type GrantRow \stdClass&object{
 *     authorizable_type: string,
 *     authorizable_id: string,
 *     tenant_type: string|null,
 *     tenant_id: string|null,
 *     include_subtree: bool|int|string,
 *     application: string|null,
 *     expires_at: string|null,
 *     role_id: string,
 *     role_name: string,
 *     role_display_name: string|null,
 *     role_guard: string|null,
 *     role_tenant_type: string|null,
 *     role_tenant_id: string|null,
 *     role_catalogue_key: string|null
 * }
 */
final readonly class RoleGrantQuery
{
    /** @var int The most grantees one call takes. */
    public const int MAX_GRANTEES = 250;

    /**
     * Create a new role grant query.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     */
    public function __construct(

        /** Container the package's state is read from on every call. */
        private Container $container,
    ) {}

    /**
     * Return each grantee's live role grants that bear on the tenant, by the
     * grantee's key in the list given: those that apply in it, platform-wide or
     * made above it and reaching it included, and those made in or below it.
     *
     * @param  array<array-key, \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Contracts\AuthorizableTenant|\SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidTenantException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException
     * @throws \UnexpectedValueException
     */
    public function forTenant(array $grantees, AuthorizableTenant|Model|Reference $tenant): array
    {
        PackageState::guard($this->container);

        $reference = $tenant instanceof Reference ? $tenant : new Reference(...TenantScope::extractTenantPair($tenant));
        $tree      = TenantChain::tree();
        $chain     = TenantChain::of($reference, $tree, isFresh: true);
        $within    = GrantRoots::within($reference, $tree);

        return self::grants($grantees, static function (Builder $query, string $table) use ($chain, $within): void {
            $query->where(static function (Builder $any) use ($chain, $within, $table): void {
                $chain->grants($any, $table)->orWhere(static fn (Builder $row) => $within($row, $table));
            });
        });
    }

    /**
     * Return each grantee's live role grants in every tenant, by the grantee's
     * key in the list given. Only for a caller who may see all of them.
     *
     * @param  array<array-key, \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @return array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException
     */
    public function acrossAllTenants(array $grantees): array
    {
        PackageState::guard($this->container);

        return self::grants($grantees, static function (Builder $query, string $table): void {
            $query->where(HeldScopes::isWhole($table));
        });
    }

    /**
     * Return the grantees' live role grants that meet the condition, by role
     * name and then where they were made.
     *
     * @param  array<array-key, \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @param  \Closure(\Illuminate\Database\Query\Builder, string): void  $constrain
     * @return array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException
     */
    private static function grants(array $grantees, \Closure $constrain): array
    {
        if (\count($grantees) > self::MAX_GRANTEES) {
            throw new TooManyGranteesException(\count($grantees), self::MAX_GRANTEES);
        }

        $references = \array_map(self::referenceTo(...), $grantees);

        if ($references === []) {
            return [];
        }

        $table = GrantTarget::ROLE->table();
        $query = LiveGrants::only(self::rowsOf($references, $table), $table);

        $constrain($query, $table);

        $grants = [];

        /** @var GrantRow $row */
        foreach ($query->useWritePdo()->get() as $row) {
            $grants[$row->authorizable_type][$row->authorizable_id][] = self::grant($row);
        }

        return \array_map(static fn (Reference $grantee): array => $grants[$grantee->type][$grantee->id] ?? [], $references);
    }

    /**
     * Return the query of the role grants naming one of the grantees, each with
     * its role.
     *
     * @param  non-empty-array<array-key, \SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @param  string  $table
     * @return \Illuminate\Database\Query\Builder
     */
    private static function rowsOf(array $grantees, string $table): Builder
    {
        $roles = TableNames::get('roles');
        $ids   = [];

        foreach ($grantees as $grantee) {
            $ids[$grantee->type][] = $grantee->id;
        }

        return AuthorizationConnection::connection()->table($table)
            ->join($roles, $roles . '.id', '=', $table . '.role_id')
            ->where(static function (Builder $any) use ($table, $ids): void {
                foreach ($ids as $type => $keys) {
                    $any->orWhere(static fn (Builder $row): Builder => $row->where($table . '.authorizable_type', $type)->whereIn($table . '.authorizable_id', $keys));
                }
            })
            ->where(HeldScopes::isWhole($roles))
            ->select(\array_map(
                static fn (string $column): string => $table . '.' . $column,
                ['authorizable_type', 'authorizable_id', 'tenant_type', 'tenant_id', 'include_subtree', 'application', 'expires_at', 'role_id'],
            ))
            ->addSelect(\array_map(
                static fn (string $column): string => $roles . '.' . $column . ' as role_' . $column,
                ['name', 'display_name', 'guard', 'tenant_type', 'tenant_id', 'catalogue_key'],
            ))
            ->orderBy($roles . '.name')
            ->orderBy($table . '.role_id')
            ->orderBy($table . '.tenant_type')
            ->orderBy($table . '.tenant_id')
            ->orderBy($table . '.application');
    }

    /**
     * Return the row as a role grant.
     *
     * @param  GrantRow  $row
     * @return \SineMacula\Laravel\Authorization\Services\RoleGrant
     */
    private static function grant(object $row): RoleGrant
    {
        return new RoleGrant(
            new GrantedRole(
                $row->role_id,
                $row->role_name,
                $row->role_display_name,
                $row->role_guard,
                self::tenant($row->role_tenant_type, $row->role_tenant_id),
                $row->role_catalogue_key,
            ),
            self::tenant($row->tenant_type, $row->tenant_id),
            (bool) $row->include_subtree,
            $row->application,
            UtcDateTime::toUtc($row->expires_at)?->toImmutable(),
        );
    }

    /**
     * Return the tenant the columns name, or null for the platform.
     *
     * @param  string|null  $type
     * @param  string|null  $id
     * @return \SineMacula\Laravel\Authorization\Support\Reference|null
     */
    private static function tenant(?string $type, ?string $id): ?Reference
    {
        return $type === null || $id === null ? null : new Reference($type, $id);
    }

    /**
     * Return the reference to the grantee, refusing one that names no record.
     *
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     */
    private static function referenceTo(Model|Reference $grantee): Reference
    {
        $reference = Reference::of($grantee);

        return $reference->type === '' || $reference->id === '' ? throw new InvalidGranteeException($grantee) : $reference;
    }
}
