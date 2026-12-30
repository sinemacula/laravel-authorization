<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Query;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Config\TableNames;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Preview\Previewing;
use SineMacula\Laravel\Authorization\Preview\PreviewResource;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\RoleGraph;

/**
 * Reads the tenants a decision's sources may sit at, the anchors the scope's
 * classes of rows are cut at: rows whose tenant chains meet the anchors alike
 * read the same sources, since every source is matched to a chain by the tenant
 * it sits at (`TenantChain::grants()`, `owners()`).
 *
 * The candidates are read on the authorization connection, with no filter on
 * tenant, expiry or application, so they are never fewer than the tenants the
 * sources a check reads sit at:
 *
 * - the tenants of the grants, break-glass activations, policies and boundaries
 *   of the subject and its identity;
 * - the tenants of the policies attached to the roles they hold anywhere, and
 *   to every role above those;
 * - the tenants owning those roles, and the permissions granted to the subject
 *   and its identity directly or through those roles;
 * - the tenants of every guardrail, and of every policy attached to the type or
 *   its records.
 *
 * The last are also the tenants whose own sources a row admitted from outside
 * the request's scope reads (its tenant chain's guardrails, and the denies
 * attached in its tenant chain), so they are told apart.
 *
 * For the target of a running use of a preview, whose every class of rows is
 * also admitted, as the previewer, where it is decided (see
 * `Preview\PreviewAdmission`), the grants are read for the previewer too, with
 * the tenants of every policy attached to preview resources, so the previewer
 * reads the same sources across each class as the target does, and a class is
 * cut wherever either's might differ.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class ScopeAnchors
{
    /**
     * Return the tenants every source of a decision may sit at, the subject's
     * grants, and a preview's previewer's, read only when asked, and those
     * whose own sources a row admitted from outside the scope reads; each
     * tenant once.
     *
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @param  string  $type
     * @param  bool  $isGrantRead
     * @return array{list<\SineMacula\Laravel\Authorization\Support\Reference>, list<\SineMacula\Laravel\Authorization\Support\Reference>}
     */
    public static function read(Subject $subject, string $type, bool $isGrantRead): array
    {
        $previewer = $isGrantRead ? Previewing::previewerOf($subject) : null;
        $grantees  = [...$isGrantRead ? self::granteesOf($subject) : [], ...$previewer === null ? [] : self::granteesOf($previewer)];
        $attached  = static fn (string $type): \Closure => static fn (Builder $query, string $table): Builder => $query->where("{$table}.resource_type", $type);

        return self::distinct([
            ...self::grantTenantsOf($grantees),
            ...$previewer === null ? [] : [self::tenantsOf('resource_policies', $attached(PreviewResource::TYPE))],
            self::tenantsOf('guardrails', static fn (Builder $query): Builder => $query, true),
            self::tenantsOf('resource_policies', $attached($type), true),
        ]);
    }

    /**
     * Return a query for the tenants of each: the grants, break-glass
     * activations, policies and boundaries of the grantees, the policies
     * attached to the roles they hold, or hold through an activation, and every
     * role above them, and the owners of those roles and of the permissions
     * granted. Activations are read only while break-glass is enabled.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @return list<\Illuminate\Database\Query\Builder>
     */
    private static function grantTenantsOf(array $grantees): array
    {
        if ($grantees === []) {
            return [];
        }

        $isHeld  = static fn (Builder $query, string $table): Builder => self::whereGrantee($query, $table, $grantees);
        $holding = ['authorizable_roles', ...BreakGlassActivations::isEnabled() ? ['break_glass'] : []];
        $roles   = \array_keys(RoleGraph::reach(self::rolesOf($holding, $isHeld)));

        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $roleClass */
        $roleClass = ModelClasses::get('role');
        $roleType  = (new $roleClass)->getMorphClass();

        $direct    = $isHeld(self::query('authorizable_permissions'), self::table('authorizable_permissions'))->select('permission_id');
        $inherited = self::query('role_permissions')->whereIn('role_id', $roles)->select('permission_id');
        $byRoles   = static fn (Builder $query, string $table): Builder => $query->where("{$table}.authorizable_type", $roleType)->whereIn("{$table}.authorizable_id", $roles);

        return [
            ...\array_map(
                static fn (string $name): Builder => self::tenantsOf($name, $isHeld),
                [...$holding, 'authorizable_permissions', 'authorizable_policies', 'authorizable_boundaries'],
            ),
            self::tenantsOf('authorizable_policies', $byRoles),
            self::tenantsOf('roles', static fn (Builder $query, string $table): Builder => $query->whereIn("{$table}.id", $roles)),
            self::tenantsOf('permissions', static fn (Builder $query, string $table): Builder => $query->whereIn("{$table}.id", $direct)),
            self::tenantsOf('permissions', static fn (Builder $query, string $table): Builder => $query->whereIn("{$table}.id", $inherited)),
        ];
    }

    /**
     * Return the subject and its identity, when that is another model, as the
     * grant tables name them; one that is not a model holds no grant there.
     *
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>
     */
    private static function granteesOf(Subject $subject): array
    {
        $grantees = [];

        foreach ([$subject->subject, $subject->identity] as $grantee) {
            if (!$grantee instanceof Model) {
                continue;
            }

            $grantees[] = Reference::of($grantee);
        }

        return $grantees;
    }

    /**
     * Limit a grant query to the rows granted to one of the grantees.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  string  $table
     * @param  list<\SineMacula\Laravel\Authorization\Support\Reference>  $grantees
     * @return \Illuminate\Database\Query\Builder
     */
    private static function whereGrantee(Builder $query, string $table, array $grantees): Builder
    {
        return $query->where(static function (Builder $query) use ($table, $grantees): void {
            foreach ($grantees as $grantee) {
                $query->orWhere(static fn (Builder $query): Builder => $query->where("{$table}.authorizable_type", $grantee->type)
                    ->where("{$table}.authorizable_id", $grantee->id));
            }
        });
    }

    /**
     * Return the keys of the roles the tables' rows the constraint keeps grant,
     * in one query.
     *
     * @param  non-empty-list<string>  $names
     * @param  \Closure(\Illuminate\Database\Query\Builder, string): \Illuminate\Database\Query\Builder  $constrain
     * @return list<string>
     */
    private static function rolesOf(array $names, \Closure $constrain): array
    {
        $queries = \array_map(static fn (string $name): Builder => $constrain(self::query($name), self::table($name))->select('role_id'), $names);

        /** @var list<string> */
        return self::together($queries)->pluck('role_id')->unique()->values()->all();
    }

    /**
     * Return a query for the distinct tenants of the table's rows the
     * constraint keeps, each with whether it is one whose own sources a row
     * admitted from outside reads.
     *
     * @param  string  $name
     * @param  \Closure(\Illuminate\Database\Query\Builder, string): \Illuminate\Database\Query\Builder  $constrain
     * @param  bool  $isAdmitting
     * @return \Illuminate\Database\Query\Builder
     */
    private static function tenantsOf(string $name, \Closure $constrain, bool $isAdmitting = false): Builder
    {
        $table = self::table($name);

        return $constrain(self::query($name), $table)
            ->whereNotNull("{$table}.tenant_type")
            ->whereNotNull("{$table}.tenant_id")
            ->distinct()
            ->select(["{$table}.tenant_type", "{$table}.tenant_id"])
            ->selectRaw(($isAdmitting ? '1' : '0') . ' as is_admitting');
    }

    /**
     * Return the tenants the queries select, read in one query, and those any
     * selects as admitting, each once, in the order first found.
     *
     * @param  non-empty-list<\Illuminate\Database\Query\Builder>  $queries
     * @return array{list<\SineMacula\Laravel\Authorization\Support\Reference>, list<\SineMacula\Laravel\Authorization\Support\Reference>}
     */
    private static function distinct(array $queries): array
    {
        $tenants   = [];
        $admitting = [];

        foreach (self::together($queries)->get() as $row) {
            ['tenant_type' => $type, 'tenant_id' => $id, 'is_admitting' => $isAdmitting] = (array) $row;

            $tenant = new Reference(\is_scalar($type) ? (string) $type : '', \is_scalar($id) ? (string) $id : '');
            $key    = \serialize($tenant);

            $tenants[$key] = $tenant;

            if (!$isAdmitting) {
                continue;
            }

            $admitting[$key] = $tenant;
        }

        return [\array_values($tenants), \array_values($admitting)];
    }

    /**
     * Return one query for the rows of every query, on the write connection.
     *
     * @param  non-empty-list<\Illuminate\Database\Query\Builder>  $queries
     * @return \Illuminate\Database\Query\Builder
     */
    private static function together(array $queries): Builder
    {
        $first = \array_shift($queries);

        foreach ($queries as $query) {
            $first->unionAll($query);
        }

        return $first->useWritePdo();
    }

    /**
     * Return a query of the table on the authorization connection.
     *
     * @param  string  $name
     * @return \Illuminate\Database\Query\Builder
     */
    private static function query(string $name): Builder
    {
        return AuthorizationConnection::connection()->table(self::table($name));
    }

    /**
     * Return the table `authorization.tables` names for the key.
     *
     * @param  string  $name
     * @return string
     */
    private static function table(string $name): string
    {
        return TableNames::get($name);
    }
}
