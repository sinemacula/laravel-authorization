<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Enums\DependencyPhase;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\Support\StoredRecords;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * What one try of a delegated operation's decisions read, locked and pinned, so
 * the operation never commits on authority that changed under it (the
 * concurrency protocol).
 *
 * Every set of rows a decision depends on is read with `lockForUpdate()` on the
 * write connection before the decision reads it, and the digest of what was
 * read is kept: the actor's authority first, once, then the records the
 * operation changes, the grantee's grant rows among them, then the holders and
 * the resource policies a decision reaches, as it reads them, and last, once
 * every decision is made, the grants a grant hook's coverage check reads again
 * (see `lockCoverage()`). A service locks what it changes before it reads it,
 * so what it decides on is what the locks hold; a record it read before the
 * lock, such as a role looked up by name, is read again under the lock and
 * compared, so one that changed in between has the operation tried again rather
 * than decided on what the row no longer holds. A set a decision reaches is
 * locked only when it is no larger than
 * `authorization.administration.max_impact`; a larger one is refused as
 * unprovable without being locked.
 *
 * The parts are locked in that order within one operation, each query's keys
 * sorted, and a part locked after a later one is a mistake, refused with
 * `LogicException`. That order does not stop two operations deadlocking: one
 * operation's actor may be the other's target, or one's held role the other's
 * granted one, so each may hold a row the other waits for. PostgreSQL and MySQL
 * detect the deadlock and refuse one of the two, which is tried again when it
 * opened the transaction (see `ConflictRetries`). The tenant tree is the
 * application's and cannot be locked, so the chain of each tenant the operation
 * holds in is read afresh and kept, every decision reads it as kept (see
 * `chain()`), and a `treeChanged()` reported meanwhile marks the operation
 * moved.
 *
 * Once every change is decided and before anything is written, `validate()`
 * reads every set again as the decision would read it and, on a database whose
 * plain reads may show an older snapshot than its locks (MySQL and MariaDB),
 * under the lock too, and every chain afresh, and throws
 * `DependencyChangedException` when any differs from what was pinned, or the
 * tree was reported moved: a row the locks could not hold, one inserted where
 * none was, or one a snapshot older than the locks shows, so the operation is
 * rolled back and tried again (see `ConflictRetries`).
 *
 * The locks hold until the operation's transaction ends, so on PostgreSQL and
 * MySQL a concurrent write of a locked row waits for the operation, and only an
 * insertion the locks do not cover, or a read made before them, can still
 * differ. SQLite serialises writers and compiles no row lock, so there the
 * locks are a no-op and the second read is what catches a change.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class DependencyPins
{
    /** @var list<string> The drivers a plain read is enough to validate on. */
    private const array CURRENT_READS = ['pgsql', 'sqlite'];

    /** @var \SineMacula\Laravel\Authorization\Administration\SharedReads What the decisions read alike. */
    public readonly SharedReads $shared;

    /** @var \SineMacula\Laravel\Authorization\Enums\DependencyPhase The latest part locked so far. */
    private DependencyPhase $phase = DependencyPhase::ACTOR;

    /** @var bool Whether the actor's authority has been locked. */
    private bool $isActorLocked = false;

    /** @var array<string, array{\Illuminate\Database\Query\Builder, string, list<array<string, mixed>>}> Each set of rows pinned, by its query, with the digest and the rows read under the lock. */
    private array $rows = [];

    /** @var array<string, array{\Closure(): mixed, string}> Each part of the tenant tree pinned, a tenant's chain or the tenants below it, by its key, with how it is read and what was read. */
    private array $tree = [];

    /** @var array<string, list<\SineMacula\Laravel\Authorization\Support\Reference>> The chain of each tenant pinned, by its key, until the pins are validated. */
    private array $chains = [];

    /** @var bool Whether the tenant tree was reported changed since the first decision. */
    private bool $isTreeChanged = false;

    /**
     * Create the pins of one try of the operation, holding nothing yet.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     */
    public function __construct(

        /** The delegated operation whose decisions are pinned. */
        private readonly Operation $operation,
    ) {
        $this->shared = new SharedReads;
    }

    /**
     * Lock the actor's authority, once: its principal's and identity's grant
     * rows, their roles and the chain above them, the boundaries, the
     * guardrails in the reach of the request's tenant, the resource policies of
     * the operation type, and the permissions and policies all of those name;
     * then empty the resolution cache's memo, so the decisions read what the
     * locks hold, never what the request memoised before them.
     *
     * @return void
     *
     * @throws \LogicException
     */
    public function lockActor(): void
    {
        if ($this->isActorLocked) {
            return;
        }

        $this->isActorLocked = true;
        $tenant              = TenantScope::currentTenant();
        $grantees            = \array_filter([$this->operation->actor, $this->operation->identity]);

        AuthorityRows::in($this, DependencyPhase::ACTOR)
            ->grantees(...$grantees)
            ->tenants($tenant === null ? null : new Reference(...$tenant))
            ->resources(OperationResource::TYPE)
            ->lock();

        ResolutionCache::instance()?->tenantChanged(true);
    }

    /**
     * Lock the actor's authority, when it is not locked yet, then the grant
     * rows of each grantee and what they hold, or, for a role, its chain and
     * what it carries, before the service reads them; a role, permission or
     * policy given as a model is then compared with its row as locked (see
     * `StoredRecords::assertUnchanged()`).
     *
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  ...$grantees
     * @return void
     *
     * @throws \LogicException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function lockGrantees(Model|Reference ...$grantees): void
    {
        $this->lockActor();

        $rows = AuthorityRows::in($this, DependencyPhase::TARGET);

        foreach ($grantees as $grantee) {
            $reference = Reference::of($grantee);

            OperationGrantee::isRole($reference) ? $rows->roles($reference->id) : $rows->grantees($reference);
        }

        $rows->lock();

        StoredRecords::assertUnchanged(...\array_filter($grantees, static fn (Model|Reference $grantee): bool => $grantee instanceof Model));
    }

    /**
     * Lock the actor's authority, when it is not locked yet, then what the
     * changes change (see `AuthorityRows::change()`), and compare each role,
     * permission or policy a change hands out, takes away or redefines, as the
     * service read it, with its row as locked (see
     * `StoredRecords::assertUnchanged()`).
     *
     * @param  \SineMacula\Laravel\Authorization\Administration\OperationResource  ...$changes
     * @return void
     *
     * @throws \LogicException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function lockChanges(OperationResource ...$changes): void
    {
        $this->lockActor();

        $rows = AuthorityRows::in($this, DependencyPhase::TARGET);

        foreach ($changes as $change) {
            $rows->change($change);
        }

        $rows->lock();

        $records = \array_map(static fn (OperationResource $change): array => [$change->change?->target, $change->definition?->record], $changes);

        StoredRecords::assertUnchanged(...\array_filter(\array_merge(...\array_values($records))));
    }

    /**
     * Lock the actor's authority, when it is not locked yet, then what a
     * guardrail change changes: the policy's row, when it is saved, and the
     * guardrails of the tenant, or of the platform when it is null, and of the
     * scopes above it.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Policy  $policy
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @return void
     *
     * @throws \LogicException
     */
    public function lockGuardrail(Policy $policy, ?Reference $tenant): void
    {
        $this->lockActor();

        AuthorityRows::in($this, DependencyPhase::TARGET)->tenants($tenant)->record($policy)->lock();
    }

    /**
     * Lock the rows each query selects, for the part given, sorted by query,
     * and pin what was read, with a copy of the query, so a caller that goes on
     * to change its own never changes what is read again; return the rows,
     * those of a query pinned before as they were read then.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\DependencyPhase  $phase
     * @param  \Illuminate\Database\Query\Builder  ...$queries
     * @return list<array<string, mixed>>
     *
     * @throws \LogicException
     */
    public function lock(DependencyPhase $phase, Builder ...$queries): array
    {
        $this->enter($phase);

        $rows = [];

        foreach (self::keyed($queries) as $key => $query) {
            $this->rows[$key] ??= [clone $query, ...self::read($query, true)];
            $rows = [...$rows, ...$this->rows[$key][2]];
        }

        return $rows;
    }

    /**
     * Lock the rows the query selects, for the part given, and pin what was
     * read, when there are no more than the limit; return them, or null when
     * there are more, having locked no more than one over the limit. A set over
     * the limit is never pinned: what reads it refuses the change as
     * unprovable, so nothing it read needs to stay as it was.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\DependencyPhase  $phase
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  int  $limit
     * @return list<array<string, mixed>>|null
     *
     * @throws \LogicException
     */
    public function lockWithin(DependencyPhase $phase, Builder $query, int $limit): ?array
    {
        $this->enter($phase);

        $bounded = (clone $query)->limit($limit + 1);
        $key     = self::keyOf($bounded);
        $read    = $this->rows[$key] ?? [$bounded, ...self::read($bounded, true)];

        if (\count($read[2]) > $limit) {
            return null;
        }

        $this->rows[$key] = $read;

        return $read[2];
    }

    /**
     * Return the keys in the column of the rows the query selects, each once,
     * or null when it selects more rows than the limit, reading no more than
     * one over it. Inside a delegated operation the rows are locked and pinned
     * when they are within the limit (see `lockWithin()`), so a row added or
     * removed meanwhile is noticed before the write; elsewhere they are read as
     * they stand, so a screen's check reads what the service's does.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  string  $column
     * @param  int  $limit
     * @return list<string>|null
     *
     * @throws \LogicException
     */
    public static function keysWithin(Builder $query, string $column, int $limit): ?array
    {
        $pins = OperationScope::pins();
        $rows = $pins === null ? self::read((clone $query)->limit($limit + 1), false)[1] : $pins->lockWithin(DependencyPhase::HOLDERS, $query, $limit);

        if ($rows === null || \count($rows) > $limit) {
            return null;
        }

        /** @var list<string> $keys */
        $keys = \array_column($rows, $column);

        return \array_values(\array_unique($keys));
    }

    /**
     * Lock the rows the query selects, for the coverage part, and return them:
     * the grants a grant hook's coverage check reads again once every decision
     * is made (see `Hooks\WideningPhase`). Inside a delegated operation they
     * are locked and pinned through its pins, after every other part; inside a
     * trusted one, which has no pins, they are read under the lock directly.
     * Either way the read sees the latest committed rows, whatever snapshot the
     * transaction reads otherwise, and the rows found stay locked until it
     * ends.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @return list<array<string, mixed>>
     *
     * @throws \LogicException
     */
    public static function lockCoverage(Builder $query): array
    {
        $pins = OperationScope::pins();

        return $pins === null ? self::read($query, true)[1] : $pins->lock(DependencyPhase::COVERAGE, $query);
    }

    /**
     * Pin the chain of each tenant, read afresh once through the bound tenant
     * tree however often the tenant is given, for the part given, and return
     * the tenants of every chain, each tenant first and its ancestors after it;
     * the platform has none.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\DependencyPhase  $phase
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  ...$tenants
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>
     *
     * @throws \LogicException
     */
    public function lockChains(DependencyPhase $phase, ?Reference ...$tenants): array
    {
        $this->enter($phase);

        $chained = [];

        foreach (\array_filter($tenants) as $tenant) {
            $key   = \serialize([$tenant->type, $tenant->id]);
            $read  = static fn (): array => TenantChain::of($tenant, TenantChain::tree(), isFresh: true)->tenants;
            $chain = $this->chains[$key] ??= $read();

            $this->tree[$key] ??= [$read, \serialize($chain)];

            $chained = [...$chained, ...$chain];
        }

        return $chained;
    }

    /**
     * Return the tenant's chain as pinned, the tenant first, so every decision
     * reads one chain; null when it is not pinned, once the pins are validated,
     * and once the tree is reported moved, when it is read afresh.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return list<\SineMacula\Laravel\Authorization\Support\Reference>|null
     */
    public function chain(Reference $tenant): ?array
    {
        return $this->isTreeChanged ? null : $this->chains[\serialize([$tenant->type, $tenant->id])] ?? null;
    }

    /**
     * Mark the tenant tree moved, so the operation is tried again rather than
     * written on the chains its decisions read.
     *
     * @return void
     */
    public function treeChanged(): void
    {
        $this->isTreeChanged = true;
    }

    /**
     * Return the latest part locked so far.
     *
     * @return \SineMacula\Laravel\Authorization\Enums\DependencyPhase
     */
    public function phase(): DependencyPhase
    {
        return $this->phase;
    }

    /**
     * Pin the tenants below the tenant, as a decision read them, so one moved
     * in or out of its subtree meanwhile is noticed before the write.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @param  \SineMacula\Laravel\Authorization\Administration\GrantReach  $reach
     * @return void
     */
    public function pinReach(Reference $tenant, GrantReach $reach): void
    {
        $this->tree[\serialize(['below', $tenant->type, $tenant->id])] ??= [static fn (): GrantReach => GrantReach::below($tenant), \serialize($reach)];
    }

    /**
     * Throw when anything the decisions read has changed since it was pinned:
     * the tree reported moved, a tenant's chain or the tenants below it, or a
     * set of rows read as the decision reads it or under the lock.
     *
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function validate(): void
    {
        if ($this->isTreeChanged) {
            throw DependencyChangedException::tree();
        }

        // Everything read from here on asks the tree again.
        $this->chains = [];

        foreach ($this->tree as [$read, $pinned]) {
            if (\serialize($read()) !== $pinned) {
                throw DependencyChangedException::tree();
            }
        }

        foreach ($this->rows as [$query, $digest]) {
            if (self::isChanged($query, $digest)) {
                throw DependencyChangedException::rows(\is_string($query->from) ? $query->from : $query->toSql());
            }
        }
    }

    /**
     * Determine whether the rows the query selects differ from the digest
     * pinned, read as a decision reads them and, unless the database's plain
     * reads see what is committed, under the lock too.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  string  $digest
     * @return bool
     */
    private static function isChanged(Builder $query, string $digest): bool
    {
        $connection = $query->getConnection();
        $isCurrent  = $connection instanceof Connection && \in_array($connection->getDriverName(), self::CURRENT_READS, true);

        return self::read($query, false)[0] !== $digest || (!$isCurrent && self::read($query, true)[0] !== $digest);
    }

    /**
     * Enter the part given, refusing one before the latest part locked.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\DependencyPhase  $phase
     * @return void
     *
     * @throws \LogicException
     */
    private function enter(DependencyPhase $phase): void
    {
        if ($phase->value < $this->phase->value) {
            throw new \LogicException("The {$phase->name} dependencies of a delegated operation are locked after its {$this->phase->name} ones.");
        }

        $this->phase = $phase;
    }

    /**
     * Return the queries keyed by their table, SQL and bindings, sorted by that
     * key.
     *
     * @param  array<array-key, \Illuminate\Database\Query\Builder>  $queries
     * @return array<string, \Illuminate\Database\Query\Builder>
     */
    private static function keyed(array $queries): array
    {
        $keyed = [];

        foreach ($queries as $query) {
            $keyed[self::keyOf($query)] = $query;
        }

        \ksort($keyed, \SORT_STRING);

        return $keyed;
    }

    /**
     * Return the key a query is pinned by: its table, SQL and bindings.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @return string
     */
    private static function keyOf(Builder $query): string
    {
        return \serialize([$query->from, $query->toSql(), $query->getBindings()]);
    }

    /**
     * Read the rows the query selects on the write connection, under a lock
     * when asked, and return their digest, whatever order they came in, and the
     * rows.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @param  bool  $isLocked
     * @return array{string, list<array<string, mixed>>}
     */
    private static function read(Builder $query, bool $isLocked): array
    {
        $read = (clone $query)->useWritePdo();

        if ($isLocked) {
            $read->lockForUpdate();
        }

        /** @var list<array<string, mixed>> $rows */
        $rows  = \array_map(static fn (object $row): array => (array) $row, $read->get()->all());
        $lines = \array_map(\serialize(...), $rows);

        \sort($lines, \SORT_STRING);

        return [\hash('sha256', \implode("\n", $lines)), $rows];
    }
}
