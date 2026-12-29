<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Database\LiveGrants;
use SineMacula\Laravel\Authorization\Database\UtcDateTime;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;
use SineMacula\Laravel\Authorization\Support\TenantColumns;

/**
 * The rows one grantee holds in one grant table within one scope, read and
 * written by the grant service inside its transaction.
 *
 * The scope is a tenant, or the platform when it is null, and an application,
 * or every application when it is null. Grants, re-arms, reads of what is held
 * and revocations stay within the scope, so a role held in one tenant and in
 * another, or platform-wide, are separate grants. Only a grantee's deletion
 * revokes in every scope.
 *
 * A grant inserts its row with insert-or-ignore against the table's unique key,
 * so a grant the grantee already holds, including one a concurrent transaction
 * has just written, never surfaces a unique-constraint violation. When the row
 * was there, it is read back under a row lock and its expiry compared. A grant
 * of a row that is gone writes nothing on every driver: SQLite and PostgreSQL
 * refuse the insert on its foreign key, and on MySQL `INSERT IGNORE` turns the
 * failure into a warning and no row is read back.
 *
 * Every row the writer inserts or rewrites records the actor the call names in
 * `granted_by_type` and `granted_by_id`, both null for console and system work.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class GrantTable extends ExpiringGrants
{
    /** @var string The alias every read of the granted key selects it as. */
    private const string AS_TARGET = ' as target_id';

    /**
     * Create a new grant table writer.
     *
     * @param  \Illuminate\Database\Connection  $connection
     * @param  string  $table
     * @param  string  $column
     * @param  string  $granteeType
     * @param  string  $granteeId
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $grantedBy
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  bool  $includeSubtree
     * @param  string|null  $application
     * @param  array<array-key, bool>  $reaches
     */
    public function __construct(

        /** The package connection the grant table lives on. */
        private Connection $connection,

        /** The grant table. */
        private string $table,

        /** The column that names the granted row. */
        private string $column,

        /** The grantee's morph type. */
        private string $granteeType,

        /** The grantee's key. */
        private string $granteeId,

        /** Who makes the grants, recorded on each row written; null for none. */
        private ?Reference $grantedBy = null,

        /** The tenant the grants hold in; null for platform-wide. */
        private ?Reference $tenant = null,

        /** Whether the grants written also hold in the tenants below the tenant. */
        private bool $includeSubtree = true,

        /** The application the grants hold in; null for every application. */
        private ?string $application = null,

        /** Whether each grant written with a reach of its own also holds below the tenant, keyed by key. */
        private array $reaches = [],
    ) {}

    /**
     * Grant the given row with the given expiry, and the writer's reach.
     *
     * Granting what is held with the same expiry and reach changes nothing. A
     * different expiry is written with the reach; the same expiry with a
     * different reach changes the reach alone. Null when no row could be
     * written.
     *
     * @param  string  $id
     * @param  \DateTimeInterface|null  $expiresAt
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null
     */
    #[\Override]
    public function grant(string $id, ?\DateTimeInterface $expiresAt): ?GrantChange
    {
        return $this->withReach([$id => parent::grant($id, $expiresAt)])[$id];
    }

    /**
     * Re-arm each of the given rows as `rearmEach()` does, writing each listed
     * with a reach of its own with it, and change the reach of such a row held
     * live with the other, keeping its expiry, as a sync does. A changed reach
     * is reported as `REACH_CHANGED`, with the expiry the row keeps.
     *
     * @param  list<string>  $ids
     * @param  list<string>  $held
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @param  array<array-key, bool>  $reaches
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null>
     *
     * @throws \Throwable
     */
    public function rearmEachWithReach(array $ids, array $held, ?\DateTimeInterface $expiresAt, Carbon $now, array $reaches): array
    {
        $table = new self(
            $this->connection,
            $this->table,
            $this->column,
            $this->granteeType,
            $this->granteeId,
            $this->grantedBy,
            $this->tenant,
            $this->includeSubtree,
            $this->application,
            $reaches,
        );

        $changes = $table->rearmEach($ids, $held, $expiresAt, $now);

        return \array_replace($changes, $table->withReach(\array_intersect_key($changes, $reaches)));
    }

    /**
     * Return the keys of the rows the grantee holds in the scope, among the
     * given ones when a list is given, whether or not the grant has expired;
     * under a row lock when asked, so none of them changes or goes until the
     * transaction ends.
     *
     * @param  list<string>|null  $ids
     * @param  bool  $isLocked
     * @return list<string>
     */
    public function held(?array $ids = null, bool $isLocked = false): array
    {
        // PostgreSQL refuses a row lock on a distinct read.
        $query = $isLocked ? $this->inScope()->lockForUpdate() : $this->inScope()->distinct();

        if ($ids !== null) {
            $query->whereIn($this->column, $ids);
        }

        $keys = \array_map(static fn (mixed $key): string => \is_scalar($key) ? (string) $key : '', $query->pluck($this->column)->all());

        return \array_values(\array_unique($keys));
    }

    /**
     * Return the expiry and the reach of each row the grantee holds live in the
     * scope, among the given keys, keyed by key, whose grant has not expired at
     * the instant given, else now, read on the write connection: when it
     * expires, null for never, and whether it reaches the tenants below its
     * tenant. The table holds at most one row of a key in a scope, so each
     * once. Asked to lock, every row of the keys, expired or not, is read under
     * a row lock, which sees the latest committed rows, whatever snapshot the
     * transaction reads otherwise, and holds them until it ends, so none is
     * re-armed meanwhile; the live ones are returned.
     *
     * @param  list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $now
     * @param  bool  $isLocked
     * @return array<string, array{\Illuminate\Support\Carbon|null, bool}>
     */
    public function liveRows(array $ids, ?Carbon $now = null, bool $isLocked = false): array
    {
        $at    = $now ?? Carbon::now('UTC');
        $query = $isLocked ? $this->inScope()->lockForUpdate() : LiveGrants::only($this->inScope()->useWritePdo(), $this->table, $at);
        $rows  = [];

        foreach ($query->whereIn($this->column, $ids)->get([$this->column . self::AS_TARGET, 'expires_at', 'include_subtree']) as $row) {
            /** @var array{target_id: string, expires_at: mixed, include_subtree: bool|int|string} $columns */
            $columns   = (array) $row;
            $expiresAt = UtcDateTime::toUtc($columns['expires_at']);

            if ($expiresAt !== null && !$expiresAt->isAfter($at)) {
                continue;
            }

            $rows[$columns['target_id']] = [$expiresAt, (bool) $columns['include_subtree']];
        }

        return $rows;
    }

    /**
     * Return the expiry and the reach of the row the grantee holds live in the
     * scope for the key, at the instant given, else now, read on the write
     * connection: when it expires, null for never, and whether it reaches the
     * tenants below its tenant; null when the grantee holds no live row of it.
     * Asked to lock, the row is read under a row lock, expired or not, as
     * `liveRows()` reads.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $now
     * @param  bool  $isLocked
     * @return array{\Illuminate\Support\Carbon|null, bool}|null
     */
    public function liveRow(string $id, ?Carbon $now = null, bool $isLocked = false): ?array
    {
        return $this->liveRows([$id], $now, $isLocked)[$id] ?? null;
    }

    /**
     * Delete the grantee's rows in the scope for the given keys, and return how
     * many were deleted.
     *
     * @param  list<string>  $ids
     * @return int
     */
    public function revoke(array $ids): int
    {
        return $this->inScope()->whereIn($this->column, $ids)->delete();
    }

    /**
     * Return whether each of the given rows the grantee holds in the scope
     * reaches the tenants below the tenant, keyed by the granted key, for the
     * events of their revocation; under a row lock when asked.
     *
     * @param  list<string>  $ids
     * @param  bool  $isLocked
     * @return array<string, bool>
     */
    public function reaches(array $ids, bool $isLocked = false): array
    {
        $reaches = [];
        $query   = $this->inScope()->when($isLocked, static fn (Builder $query): Builder => $query->lockForUpdate())->whereIn($this->column, $ids);

        foreach ($query->get([$this->column . self::AS_TARGET, 'include_subtree']) as $row) {
            /** @var array{target_id: string, include_subtree: bool|int|string} $columns */
            $columns = (array) $row;

            $reaches[$columns['target_id']] = (bool) $columns['include_subtree'];
        }

        return $reaches;
    }

    /**
     * Return every grant the grantee holds, in any scope, as its granted key,
     * the scope it holds in (its tenant, null for platform-wide, and its reach)
     * and its expiry, for the revocation of everything a deleted grantee held;
     * and, read in the same query, each row naming half a tenant, which the
     * package never writes and which holds in no scope, as its granted key, its
     * tenant columns as stored and its application. Asked to lock, the rows are
     * read under a row lock, as `liveRows()` reads.
     *
     * @param  bool  $isLocked
     * @return array{
     *     list<array{0: string, 1: \SineMacula\Laravel\Authorization\Support\GrantScope, 2: \Illuminate\Support\Carbon|null}>,
     *     list<array{target_id: string, tenant_type: string|null, tenant_id: string|null, application: string|null}>
     * }
     */
    public function grantsInEveryScope(bool $isLocked = false): array
    {
        $grants    = [];
        $malformed = [];
        $selected  = [$this->column . self::AS_TARGET, 'tenant_type', 'tenant_id', 'include_subtree', 'application', 'expires_at'];

        $query = $this->grantee()->when($isLocked, static fn (Builder $query): Builder => $query->lockForUpdate());

        foreach ($query->get($selected) as $row) {
            /** @var array{target_id: string, tenant_type: string|null, tenant_id: string|null, include_subtree: bool|int|string, application: string|null, expires_at: mixed} $columns */
            $columns = (array) $row;
            $type    = $columns['tenant_type'];

            if (TenantColumns::isHalf($type, $columns['tenant_id'])) {
                $malformed[] = ['target_id' => $columns['target_id'], 'tenant_type' => $type, 'tenant_id' => $columns['tenant_id'], 'application' => $columns['application']];

                continue;
            }

            $tenant   = $type === null ? null : new Reference($type, (string) $columns['tenant_id']);
            $grants[] = [$columns['target_id'], new GrantScope($tenant, $columns['application'], (bool) $columns['include_subtree']), UtcDateTime::toUtc($columns['expires_at'])];
        }

        return [$grants, $malformed];
    }

    /**
     * Delete the grantee's row naming half a tenant, matched as stored, by its
     * granted key, tenant columns and application, and return how many rows
     * were deleted: none when it is no longer there.
     *
     * @param  array{target_id: string, tenant_type: string|null, tenant_id: string|null, application: string|null}  $row
     * @return int
     */
    public function revokeMalformed(array $row): int
    {
        return $this->grantee()
            ->where($this->column, $row['target_id'])
            ->where('tenant_type', $row['tenant_type'])
            ->where('tenant_id', $row['tenant_id'])
            ->where('application', $row['application'])
            ->delete();
    }

    /**
     * Delete exactly the grantee's rows given, each by its granted key and
     * scope, in one statement, so a row written after they were read is kept.
     *
     * @param  list<array{0: string, 1: \SineMacula\Laravel\Authorization\Support\GrantScope}>  $grants
     * @return void
     */
    public function revokeEach(array $grants): void
    {
        if ($grants === []) {
            return;
        }

        $this->grantee()->where(function (Builder $query) use ($grants): void {
            foreach ($grants as [$id, $scope]) {
                $query->orWhere(fn (Builder $row): Builder => $row
                    ->where($this->column, $id)
                    ->where('application', $scope->application)
                    ->where('tenant_type', $scope->tenant?->type)
                    ->where('tenant_id', $scope->tenant?->id));
            }
        })->delete();
    }

    /**
     * Insert the row in the scope unless the table already holds it, and report
     * whether it was inserted.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     *
     * @throws \Throwable
     */
    #[\Override]
    protected function store(string $id, ?Carbon $expiresAt): bool
    {
        return self::inserted($this->connection, fn (): bool => $this->connection->table($this->table)->insertOrIgnore($this->newRow($id, $expiresAt)) === 1);
    }

    /**
     * Insert every row in the scope, and report whether they were inserted.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     *
     * @throws \Throwable
     */
    #[\Override]
    protected function storeAll(array $ids, ?Carbon $expiresAt): bool
    {
        return self::insertedAll($this->connection, $this->table, \array_map(fn (string $id): array => $this->newRow($id, $expiresAt), $ids));
    }

    /**
     * Read the expiry and the reach of the rows in the scope under a row lock,
     * leaving out any that is not there.
     *
     * @param  non-empty-list<string>  $ids
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange>
     */
    #[\Override]
    protected function lockedRows(array $ids): array
    {
        $held = [];

        foreach ($this->inScope()->whereIn($this->column, $ids)->lockForUpdate()->get([$this->column . self::AS_TARGET, 'expires_at', 'include_subtree']) as $row) {
            /** @var array{target_id: string, expires_at: mixed, include_subtree: bool|int|string} $columns */
            $columns = (array) $row;

            $held[$columns['target_id']] = new GrantChange(GrantOutcome::UNCHANGED, UtcDateTime::toUtc($columns['expires_at']), (bool) $columns['include_subtree']);
        }

        return $held;
    }

    /**
     * Write the new expiry, the reach, and the actor making the grant again, to
     * the rows in the scope.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return void
     */
    #[\Override]
    protected function writeExpiry(array $ids, ?Carbon $expiresAt): void
    {
        $this->write($ids, ['expires_at' => $expiresAt]);
    }

    /**
     * Write the reach, the actor making the grant again, and the further
     * columns given, to the rows in the scope.
     *
     * @param  non-empty-list<string>  $ids
     * @param  array<string, \Illuminate\Support\Carbon|null>  $columns
     * @return void
     */
    private function write(array $ids, array $columns = []): void
    {
        foreach ([true, false] as $reach) {
            $reaching = \array_filter($ids, fn (string $id): bool => ($this->reaches[$id] ?? $this->includeSubtree) === $reach);

            if ($reaching === []) {
                continue;
            }

            $this->inScope()->whereIn($this->column, $reaching)->update([
                'include_subtree' => $reach,
                'granted_by_type' => $this->grantedBy?->type,
                'granted_by_id'   => $this->grantedBy?->id,
                'updated_at'      => Carbon::now(),
                ...$columns,
            ]);
        }
    }

    /**
     * Return the columns of a new row in the scope.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return array<string, mixed>
     */
    private function newRow(string $id, ?Carbon $expiresAt): array
    {
        $now = Carbon::now();

        return [
            $this->column       => $id,
            'authorizable_type' => $this->granteeType,
            'authorizable_id'   => $this->granteeId,
            'tenant_type'       => $this->tenant?->type,
            'tenant_id'         => $this->tenant?->id,
            'include_subtree'   => $this->reaches[$id] ?? $this->includeSubtree,
            'application'       => $this->application,
            'expires_at'        => $expiresAt,
            'granted_by_type'   => $this->grantedBy?->type,
            'granted_by_id'     => $this->grantedBy?->id,
            'created_at'        => $now,
            'updated_at'        => $now,
        ];
    }

    /**
     * Return the changes, or, for each that left a held row as it was but the
     * row holds with the other reach than the writer's, write the writer's
     * reach to it, keeping its expiry, and report the reach changed.
     *
     * @param  array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null>  $changes
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null>
     */
    private function withReach(array $changes): array
    {
        $isOther = fn (?GrantChange $change, int|string $id): bool => $change?->outcome === GrantOutcome::UNCHANGED
            && $change->previousReach !== ($this->reaches[$id] ?? $this->includeSubtree);
        $others = \array_filter($changes, $isOther, \ARRAY_FILTER_USE_BOTH);

        if ($others === []) {
            return $changes;
        }

        $this->write(\array_map(\strval(...), \array_keys($others)));

        return \array_replace($changes, \array_map(
            static fn (?GrantChange $change): GrantChange => new GrantChange(GrantOutcome::REACH_CHANGED, $change?->previousExpiresAt, $change?->previousReach),
            $others,
        ));
    }

    /**
     * Query the grantee's rows in the scope: its tenant, or platform-wide, and
     * its application, or every application.
     *
     * @return \Illuminate\Database\Query\Builder
     */
    private function inScope(): Builder
    {
        $query = $this->application === null ? $this->grantee()->whereNull('application') : $this->grantee()->where('application', $this->application);

        if ($this->tenant === null) {
            return TenantChain::whereNullTenant($query, 'tenant_type', 'tenant_id');
        }

        return $query->where('tenant_type', $this->tenant->type)->where('tenant_id', $this->tenant->id);
    }

    /**
     * Query every row the grantee holds in the table.
     *
     * @return \Illuminate\Database\Query\Builder
     */
    private function grantee(): Builder
    {
        return $this->connection->table($this->table)
            ->where('authorizable_type', $this->granteeType)
            ->where('authorizable_id', $this->granteeId);
    }
}
