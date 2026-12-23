<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Config\SwitchConfigValidator;
use SineMacula\Laravel\Authorization\Config\TableNames;
use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Database\CommonTables;
use SineMacula\Laravel\Authorization\Database\ComposedExpression;
use SineMacula\Laravel\Authorization\Database\ExactReferences;
use SineMacula\Laravel\Authorization\Database\KeyAsText;
use SineMacula\Laravel\Authorization\Database\LiveGrants;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;

/**
 * The statements that find which permissions and policies each asked pair of a
 * grantee and a tenant holds somewhere in the tenant's subtree, one statement
 * for each kind, whatever it is asked about.
 *
 * A route counts only where a check could use all of it: in some tenant of the
 * subtree where every grant on it holds and every role and permission on it is
 * visible (see `HeldScopes::together()`).
 *
 * Each statement starts from the grantees' own rows and reads, in order:
 *
 * - `held_pairs`: each pair's number and tenant;
 * - `held_grantees`: the grantees whose grants reach each pair;
 * - `held_grants`: their live role grants and activations;
 * - `held_owners`: for each role granted and each role it reaches, the carrier,
 *   the owner of every role from the one to the other;
 * - `held_roles`: each role granted with each of its carriers;
 * - `held_carried`: what the carriers carry of the kind asked;
 * - `held_direct`: what the grantees hold directly of the kind asked;
 * - `held_named`: every tenant asked about or named by a route;
 * - `held_above`: the ancestors of those tenants.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @phpstan-type AskedPair array{
 *     tenant: \SineMacula\Laravel\Authorization\Support\Reference,
 *     grantees: non-empty-list<\SineMacula\Laravel\Authorization\Support\Reference>,
 *     activated: \SineMacula\Laravel\Authorization\Support\Reference|null
 * }
 */
final readonly class HeldRoutes
{
    /** @var \Illuminate\Database\Connection The package's connection. */
    private Connection $connection;

    /** @var \SineMacula\Laravel\Authorization\Support\HeldScopes How the statements write and compare scopes. */
    private HeldScopes $scopes;

    /** @var \Illuminate\Support\Carbon The instant every expiry is compared with. */
    private Carbon $now;

    /**
     * Create the statements of the pairs, by their number: the tenant, the
     * grantees whose grants reach the subject, and the one whose activations
     * do, or null.
     *
     * @param  non-empty-array<int, AskedPair>  $pairs
     * @param  \SineMacula\Laravel\Authorization\Reviews\ApplicationSelector  $application
     * @param  \SineMacula\Laravel\Authorization\Contracts\BulkTenantTree  $tree
     */
    public function __construct(

        /** The pairs asked about. */
        private array $pairs,

        /** The application whose grants count. */
        private ApplicationSelector $application,

        /** The tree the ancestors are read from. */
        private BulkTenantTree $tree,
    ) {
        $this->connection = AuthorizationConnection::connection();
        $this->scopes     = new HeldScopes($this->connection);
        $this->now        = Carbon::now('UTC');
    }

    /**
     * Return the statement of the permissions held that could cover one of the
     * actions, each row the pair's number and the permission's key and name:
     * those named as an action, and every pattern, since only PHP matches one.
     *
     * @param  list<string>  $actions
     * @return array{0: string, 1: list<mixed>}
     */
    public function permissions(array $actions): array
    {
        $table = TableNames::get('permissions');
        $edges = TableNames::get('role_permissions');
        $could = static function (Builder $any) use ($table, $actions): void {
            $any->whereIn("{$table}.name", $actions);

            foreach (['*', '?', '['] as $wildcard) {
                $any->orWhere("{$table}.name", 'like', '%' . $wildcard . '%');
            }
        };

        $carried = $this->connection->table('held_roles')
            ->join($edges, $edges . '.role_id', '=', 'held_roles.carrier_id')
            ->join($table, $table . '.id', '=', $edges . '.permission_id')
            ->where($could)
            ->where(HeldScopes::isWhole($table))
            ->select(['held_roles.role_id', 'held_roles.carrier_id', $table . '.id', "{$table}.name", ...$this->scopes->tenant($table)])
            ->selectRaw('\'\', \'\', 1, null');

        $direct = $this->granted(GrantTarget::PERMISSION)
            ->join($table, $table . '.id', '=', GrantTarget::PERMISSION->table() . '.permission_id')
            ->where($could)
            ->where(HeldScopes::isWhole($table))
            ->select(['held_grantees.pair', $table . '.id', "{$table}.name", ...$this->scopes->tenant($table), ...$this->scopes->scope(GrantTarget::PERMISSION->table())]);

        return $this->statement(LiveGrants::only($carried, $edges, $this->now), $direct);
    }

    /**
     * Return the statement of the policies held, each row the pair's number,
     * the policy's key and an empty name. A policy applies wherever it is
     * attached, whoever owns it, so its owner is written as the platform; one
     * naming half a tenant allows nothing.
     *
     * @return array{0: string, 1: list<mixed>}
     */
    public function policies(): array
    {
        $table       = TableNames::get('policies');
        $attachments = GrantTarget::POLICY->table();
        $nobody      = new ComposedExpression('\'\'');
        $columns     = [$table . '.id', $nobody, $nobody, $nobody, ...$this->scopes->scope($attachments)];

        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $role */
        $role = ModelClasses::get('role');

        $carried = $this->connection->table('held_roles')
            ->join($attachments, static function (JoinClause $join) use ($attachments, $role): void {
                $join->on($attachments . '.authorizable_id', '=', new KeyAsText('held_roles.carrier_id', uuid: true))
                    ->where($attachments . '.authorizable_type', '=', (new $role)->getMorphClass());
            })
            ->join($table, $table . '.id', '=', $attachments . '.policy_id')
            ->where(HeldScopes::isWhole($table))
            ->select(['held_roles.role_id', 'held_roles.carrier_id', ...$columns]);

        $direct = $this->granted(GrantTarget::POLICY)
            ->join($table, $table . '.id', '=', $attachments . '.policy_id')
            ->where(HeldScopes::isWhole($table))
            ->select(['held_grantees.pair', ...$columns]);

        return $this->statement(
            InlinePolicies::attachedToTheirGrantee($this->live($carried, $attachments), $attachments),
            InlinePolicies::attachedToTheirGrantee($direct, $attachments),
        );
    }

    /**
     * Return the statement of what the roles granted carry, and of what is held
     * directly, in the subtree of each pair's tenant.
     *
     * @param  \Illuminate\Database\Query\Builder  $carried
     * @param  \Illuminate\Database\Query\Builder  $direct
     * @return array{0: string, 1: list<mixed>}
     */
    private function statement(Builder $carried, Builder $direct): array
    {
        $tables = new CommonTables($this->connection);
        $scope  = ['scope_type', 'scope_id', 'reaches', 'application'];
        $held   = ['target_id', 'name', 'owner_type', 'owner_id', ...$scope];

        $tables->add('held_pairs', ['pair', 'tenant_type', 'tenant_id'], ...$this->pairRows());
        $tables->add('held_grantees', ['pair', 'grantee_type', 'grantee_id', 'is_activated'], ...$this->granteeRows());
        $tables->add('held_grants', ['pair', 'role_id', ...$scope], ...$this->roleGrants());
        $tables->add('held_owners', ['role_id', 'carrier_id', 'owner_type', 'owner_id'], ...$this->owners());
        $tables->add('held_roles', ['role_id', 'carrier_id'], $this->connection->table('held_owners')->select(['role_id', 'carrier_id']));
        $tables->add('held_carried', ['role_id', 'carrier_id', ...$held], $carried);
        $tables->add('held_direct', ['pair', ...$held], $direct);
        $tables->add('held_named', ['tenant_type', 'tenant_id'], ...$this->named());
        $tables->add('held_above', ['tenant_type', 'tenant_id', 'ancestor_type', 'ancestor_id'], $this->scopes->above($this->tree));

        return $tables->select($this->throughRoles(), $this->directly());
    }

    /**
     * Return a row for each pair.
     *
     * @return non-empty-list<\Illuminate\Database\Query\Builder>
     */
    private function pairRows(): array
    {
        $rows = [];

        foreach ($this->pairs as $number => ['tenant' => $tenant]) {
            $rows[] = $this->literal($number, $tenant);
        }

        return $rows;
    }

    /**
     * Return a row for each grantee of each pair.
     *
     * @return non-empty-list<\Illuminate\Database\Query\Builder>
     */
    private function granteeRows(): array
    {
        $rows = [];

        foreach ($this->pairs as $number => ['grantees' => $grantees, 'activated' => $activated]) {
            foreach ($grantees as $grantee) {
                $rows[] = $this->literal($number, $grantee)->addSelect(new ComposedExpression($grantee === $activated ? '1' : '0'));
            }
        }

        return $rows;
    }

    /**
     * Return the live role grants of the grantees, and the live activations of
     * those whose activations count.
     *
     * @return non-empty-list<\Illuminate\Database\Query\Builder>
     */
    private function roleGrants(): array
    {
        $activations = TableNames::get('break_glass');
        $columns     = fn (string $table): array => ['held_grantees.pair', $table . '.role_id', ...$this->scopes->scope($table)];
        $activated   = $this->application->constrain($this->ofGrantees($activations), $activations)
            ->where('held_grantees.is_activated', 1)
            ->where(HeldScopes::isWhole($activations));

        return [
            $this->granted(GrantTarget::ROLE)->select($columns(GrantTarget::ROLE->table())),
            BreakGlassActivations::live($activated, $activations, $this->now)->select($columns($activations)),
        ];
    }

    /**
     * Return the owners a tenant must see for each role granted to give what
     * each carrier it reaches carries: its own, and, when the hierarchy is
     * enabled, those of the roles above it up to and including the carrier. A
     * chain ends at a role naming half a tenant, and a stored cycle, which a
     * check refuses where it sees it, ends at the role granted or as a row
     * found is not added again.
     *
     * @return non-empty-list<\Illuminate\Database\Query\Builder>
     */
    private function owners(): array
    {
        $table  = TableNames::get('roles');
        $owners = [$this->connection->table('held_grants')
            ->join($table, $table . '.id', '=', 'held_grants.role_id')
            ->where(HeldScopes::isWhole($table))
            ->select([$table . '.id', $table . '.id as carrier_id', ...$this->scopes->tenant($table)])];

        if (!SwitchConfigValidator::isEnabled('hierarchy')) {
            return $owners;
        }

        // Each step keeps the owners so far and adds the parent's, joined twice
        // over, as a recursive query may name itself only once.
        $grammar = $this->connection->getQueryGrammar();
        $added   = $this->connection->query()->selectRaw('0 as is_added')->unionAll($this->connection->query()->selectRaw('1'));
        $owner   = \array_map(static function (string $part) use ($grammar, $table): ComposedExpression {
            [$flag, $parent, $kept] = \array_map($grammar->wrap(...), ['added.is_added', "{$table}.tenant_{$part}", "held_owners.owner_{$part}"]);

            return new ComposedExpression("case when {$flag} = 1 then coalesce({$parent}, '') else {$kept} end");
        }, ['type', 'id']);

        $owners[] = $this->connection->table('held_owners')
            ->join($table . ' as carrier', 'carrier.id', '=', 'held_owners.carrier_id')
            ->join($table, $table . '.id', '=', 'carrier.parent_id')
            ->crossJoinSub($added, 'added')
            ->whereColumn($table . '.id', '<>', 'held_owners.role_id')
            ->where(HeldScopes::isWhole($table))
            ->select(['held_owners.role_id', $table . '.id', ...$owner]);

        return $owners;
    }

    /**
     * Return every tenant asked about, or named by a grant or by the owner of a
     * role, permission or policy.
     *
     * @return non-empty-list<\Illuminate\Database\Query\Builder>
     */
    private function named(): array
    {
        $tenants = [$this->connection->table('held_pairs')->select(['tenant_type', 'tenant_id'])];
        $sources = ['held_grants' => ['scope'], 'held_owners' => ['owner'], 'held_carried' => ['owner', 'scope'], 'held_direct' => ['owner', 'scope']];

        foreach ($sources as $table => $names) {
            foreach ($names as $name) {
                $tenants[] = $this->connection->table($table)
                    ->where($name . '_type', '<>', '')
                    ->select([$name . '_type', $name . '_id']);
            }
        }

        return $tenants;
    }

    /**
     * Return what the roles granted carry for each pair: the grant, the
     * attachment, the owner of what is carried and the owner of each role on
     * the way all share a tenant of the subtree, and the grant and the
     * attachment an application.
     *
     * @return \Illuminate\Database\Query\Builder
     */
    private function throughRoles(): Builder
    {
        $asked = ['held_pairs.tenant', '1'];
        $grant = ['held_grants.scope', 'held_grants.reaches'];
        $added = ['held_carried.scope', 'held_carried.reaches'];
        $owner = ['held_carried.owner', '1'];
        $above = ['held_owners.owner', '1'];
        $other = ['other_owners.owner', '1'];

        $query = $this->connection->table('held_grants')
            ->join('held_pairs', 'held_pairs.pair', '=', 'held_grants.pair')
            ->join('held_carried', 'held_carried.role_id', '=', 'held_grants.role_id')
            ->where(static function (Builder $any): void {
                $any->whereNull('held_grants.application')
                    ->orWhereNull('held_carried.application')
                    ->orWhereColumn('held_grants.application', 'held_carried.application');
            })
            ->whereNotExists(function (Builder $apart) use ($asked, $grant, $added, $owner, $above, $other): void {
                $apart->selectRaw('1')
                    ->from('held_owners')
                    ->join('held_owners as other_owners', static function (JoinClause $join): void {
                        $join->on('other_owners.role_id', '=', 'held_owners.role_id')->on('other_owners.carrier_id', '=', 'held_owners.carrier_id');
                    })
                    ->whereColumn('held_owners.role_id', 'held_carried.role_id')
                    ->whereColumn('held_owners.carrier_id', 'held_carried.carrier_id')
                    ->where('held_owners.owner_type', '<>', '')
                    ->whereNot(fn (Builder $together): Builder => $this->scopes->together(
                        $together,
                        [$above, $asked],
                        [$above, $grant],
                        [$above, $added],
                        [$above, $owner],
                        [$above, $other],
                    ));
            })
            ->select(['held_grants.pair', 'held_carried.target_id', 'held_carried.name']);

        return $this->scopes->together($query, [$asked, $grant], [$asked, $added], [$asked, $owner], [$grant, $added], [$grant, $owner], [$added, $owner]);
    }

    /**
     * Return what is held directly for each pair: the grant and the owner of
     * what is granted share a tenant of the subtree.
     *
     * @return \Illuminate\Database\Query\Builder
     */
    private function directly(): Builder
    {
        $asked = ['held_pairs.tenant', '1'];
        $grant = ['held_direct.scope', 'held_direct.reaches'];
        $owner = ['held_direct.owner', '1'];

        $query = $this->connection->table('held_direct')
            ->join('held_pairs', 'held_pairs.pair', '=', 'held_direct.pair')
            ->select(['held_direct.pair', 'held_direct.target_id', 'held_direct.name']);

        return $this->scopes->together($query, [$asked, $grant], [$asked, $owner], [$grant, $owner]);
    }

    /**
     * Return the grantees' live grants of the kind that hold in the
     * application.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $target
     * @return \Illuminate\Database\Query\Builder
     */
    private function granted(GrantTarget $target): Builder
    {
        return $this->live($this->ofGrantees($target->table()), $target->table());
    }

    /**
     * Return the rows of the table that name a grantee as theirs.
     *
     * @param  string  $table
     * @return \Illuminate\Database\Query\Builder
     */
    private function ofGrantees(string $table): Builder
    {
        return $this->connection->table('held_grantees')->join($table, static function (JoinClause $join) use ($table): void {
            $join->on($table . '.authorizable_type', '=', 'held_grantees.grantee_type')->on($table . '.authorizable_id', '=', 'held_grantees.grantee_id');
        });
    }

    /**
     * Limit the query to the table's rows that name no half tenant, have not
     * expired and hold in the application.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  string  $table
     * @return \Illuminate\Database\Query\Builder
     */
    private function live(Builder $query, string $table): Builder
    {
        return $this->application->constrain(LiveGrants::only($query->where(HeldScopes::isWhole($table)), $table, $this->now), $table);
    }

    /**
     * Return a row of the pair's number and a reference, compared byte for byte
     * on MySQL too, where a bound value has the connection's collation.
     *
     * @param  int  $number
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $reference
     * @return \Illuminate\Database\Query\Builder
     */
    private function literal(int $number, Reference $reference): Builder
    {
        $value = $this->connection->getDriverName() === 'mysql'
            ? 'convert(? using ' . ExactReferences::CHARSET . ') collate ' . ExactReferences::COLLATION
            : '?';

        return $this->connection->query()
            ->select(new ComposedExpression((string) $number))
            ->selectRaw($value . ', ' . $value, [$reference->type, $reference->id]);
    }
}
