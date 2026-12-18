<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Administration\OperationGrantee;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Services\Support\GrantChange;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Services\Support\SyncPlan;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The removal hook phase of a grant call: the one call point every live grant a
 * call takes away or narrows goes through, trusted and delegated alike.
 *
 * It runs as `WideningPhase` runs, after it in a call that has both: before the
 * call reads or locks anything else, `before()` is handed a non-locking
 * proposal of every live grant the call takes away or narrows, and calls the
 * bound hook with them when there are any. Once every decision is made, the
 * call hands `assertCovers()` the same proposal read under a row lock, which
 * sees the latest committed rows and holds them until the call commits; unless
 * it is exactly the set the hook was called for, the try aborts with a
 * dependency conflict and the whole call is tried again from the proposal, so
 * the hook always saw what is written and a hook is never called under the
 * package's locks. Exactly, not only a subset: a hook's rule need not hold for
 * part of what it allowed. The rows the check finds are locked, expired ones
 * included, so none changes before the write; the call deletes only rows read
 * under a lock, and a write that narrows a row written after the check, which
 * PostgreSQL's read committed allows, conflicts too (`assertWrote()`).
 *
 * Inside a transaction the application opened, a try that would call the hook
 * again is thrown as `TransactionConflictException`, as for the grant hook, and
 * so is a call made inside another management call's work, with
 * `NestedGrantException`. With no hook configured or bound, nothing is read,
 * and a grantee that is a role is never handed to the hook.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class RemovalPhase
{
    /**
     * Create the phase of a call, inactive when no hook runs for it.
     *
     * @param  bool  $isActive
     * @param  list<string>  $covered
     */
    private function __construct(

        /** Whether a hook runs for the call, so its final changes are checked. */
        private bool $isActive = false,

        /** The key of each change the hook was called for, sorted. */
        private array $covered = [],
    ) {}

    /**
     * Read the live grants the proposal takes away or narrows and, when there
     * are any, call the bound hook with them, before the call takes any lock;
     * return the phase, to check the call's final changes against.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Closure(bool): list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>  $propose
     * @return self
     *
     * @throws \Throwable
     */
    public static function before(Operation $operation, Model|Reference $grantee, \Closure $propose): self
    {
        $hook      = HookRunner::bound(HookSeam::REMOVAL);
        $reference = Reference::of($grantee);

        if (!$hook instanceof GrantRemovalHook || OperationGrantee::isRole($reference)) {
            return new self;
        }

        $changes = $propose(false);

        if ($changes !== []) {
            $removal = GrantRemoval::of($operation, $reference, $changes, CarbonImmutable::now('UTC'));

            HookRunner::call(HookSeam::REMOVAL, static function () use ($hook, $removal): void {
                $hook->beforeRemoval($removal);
            });
        }

        return new self(true, self::keys($changes));
    }

    /**
     * Throw a dependency conflict unless the call's final changes, read under a
     * row lock, are exactly those the hook was called for, so the try is rolled
     * back and the call tried again; with no hook run for the call, do nothing.
     *
     * @param  \Closure(bool): list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>  $propose
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function assertCovers(\Closure $propose): void
    {
        if ($this->isActive && self::keys($propose(true)) !== $this->covered) {
            throw DependencyChangedException::removal();
        }
    }

    /**
     * Return the live grants a revocation takes away, of the rows it revokes
     * (see `GrantChanges::revocations()`).
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  list<array{
     *     \Illuminate\Database\Eloquent\Model,
     *     \SineMacula\Laravel\Authorization\Services\Support\GrantTable,
     *     string,
     *     bool|null,
     *     \SineMacula\Laravel\Authorization\Support\GrantScope
     * }>  $rows
     * @param  bool  $isLocked
     * @return list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>
     */
    public static function revocations(GrantTarget $kind, array $rows, bool $isLocked): array
    {
        $changes = [];

        foreach ($rows as [$model, $table, $key, $reach, $scope]) {
            $live = $reach === null ? null : $table->liveRow($key, isLocked: $isLocked);

            if ($live === null) {
                continue;
            }

            $changes[] = RemovedGrant::of($kind->revokeAction(), $model, $scope->tenant, $scope->application, $live);
        }

        return $changes;
    }

    /**
     * Return the live grants a sync takes away, each it drops, and those it
     * narrows, each it keeps that reaches below its tenant and is listed
     * without.
     *
     * @param  \SineMacula\Laravel\Authorization\Services\Support\SyncPlan  $plan
     * @param  bool  $isLocked
     * @return list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>
     */
    public static function ofSync(SyncPlan $plan, bool $isLocked): array
    {
        $kind    = $plan->kind;
        $scope   = $plan->written;
        $dropped = $plan->table->liveRows($plan->revoked(), isLocked: $isLocked);
        $changes = [];

        foreach ($dropped === [] ? [] : $kind->find(\array_map(\strval(...), \array_keys($dropped))) as $model) {
            $changes[] = RemovedGrant::of($kind->revokeAction(), $model, $scope->tenant, $scope->application, $dropped[GrantChanges::key($model)]);
        }

        foreach ($plan->table->liveRows($plan->kept(), isLocked: $isLocked) as $id => $held) {
            if (!$held[1] || ($plan->reaches[$id] ?? null)?->includeSubtree !== false) {
                continue;
            }

            $changes[] = RemovedGrant::of($kind->grantAction(), $plan->keep[$id], $scope->tenant, $scope->application, $held, [$held[0], false]);
        }

        return $changes;
    }

    /**
     * Return the live grants a grant narrows: each held live that it grants
     * again with an earlier expiry, or without the reach below its tenant the
     * held one has.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  list<array{\Illuminate\Database\Eloquent\Model, \SineMacula\Laravel\Authorization\Support\GrantScope}>  $grants
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  bool  $isLocked
     * @return list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>
     */
    public static function ofGrant(GrantTarget $kind, Reference $grantee, array $grants, ?\DateTimeInterface $expiresAt, bool $isLocked): array
    {
        $changes = [];

        foreach ($grants as [$model, $scope]) {
            $held = GrantChanges::table($kind, $grantee, null, $scope)->liveRow(GrantChanges::key($model), isLocked: $isLocked);

            if ($held === null || !self::narrows($held, $expiresAt, $scope->includeSubtree)) {
                continue;
            }

            $changes[] = RemovedGrant::of($kind->grantAction(), $model, $scope->tenant, $scope->application, $held, [$expiresAt, $scope->includeSubtree]);
        }

        return $changes;
    }

    /**
     * Return every live grant the grantee holds, of every kind and in every
     * scope, each taken away, read under a row lock when asked.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  bool  $isLocked
     * @return list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public static function everything(Reference $grantee, bool $isLocked): array
    {
        return self::ofEverywhere(GrantChanges::readEverywhere($grantee, $isLocked));
    }

    /**
     * Return each live grant of those read (see
     * `GrantChanges::readEverywhere()`), taken away.
     *
     * @param  list<array{
     *     \SineMacula\Laravel\Authorization\Enums\GrantTarget,
     *     \SineMacula\Laravel\Authorization\Services\Support\GrantTable,
     *     list<array{0: string, 1: \SineMacula\Laravel\Authorization\Support\GrantScope, 2: \Illuminate\Support\Carbon|null}>,
     *     list<array{target_id: string, tenant_type: string|null, tenant_id: string|null, application: string|null}>,
     *     array<string, \Illuminate\Database\Eloquent\Model>
     * }>  $read
     * @return list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public static function ofEverywhere(array $read): array
    {
        $now     = Carbon::now('UTC');
        $changes = [];

        foreach ($read as [$kind, , $grants, , $models]) {
            foreach ($grants as [$id, $scope, $expiresAt]) {
                if ($expiresAt !== null && !$expiresAt->isAfter($now)) {
                    continue;
                }

                // A locking read can see a grant of a target this transaction's
                // snapshot predates, on MySQL; the try is made again.
                $model = $models[$id] ?? throw DependencyChangedException::removal();

                $changes[] = RemovedGrant::of($kind->revokeAction(), $model, $scope->tenant, $scope->application, [$expiresAt, $scope->includeSubtree]);
            }
        }

        return $changes;
    }

    /**
     * Return the narrowing a grant written made of the live grant held, read
     * from the row as the write found it, or null when it narrowed nothing.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  \SineMacula\Laravel\Authorization\Services\Support\GrantChange  $change
     * @param  \DateTimeInterface|null  $expiresAt
     * @return \SineMacula\Laravel\Authorization\Hooks\RemovedGrant|null
     */
    public static function narrowing(GrantTarget $kind, Model $model, GrantScope $scope, GrantChange $change, ?\DateTimeInterface $expiresAt): ?RemovedGrant
    {
        $isRewritten = $change->outcome === GrantOutcome::EXPIRY_CHANGED || $change->outcome === GrantOutcome::REACH_CHANGED;
        $held        = [$change->previousExpiresAt, $change->previousReach ?? true];
        $kept        = [$change->expiryAfter($expiresAt), $scope->includeSubtree];

        if (!$isRewritten || !self::narrows($held, $kept[0], $kept[1])) {
            return null;
        }

        return RemovedGrant::of($kind->grantAction(), $model, $scope->tenant, $scope->application, $held, $kept);
    }

    /**
     * Throw a dependency conflict when a write narrowed a live grant the hook
     * was not called for, as when a row was written after the check, so the try
     * is rolled back and the call tried again; with no hook run for the call,
     * do nothing.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant|null>  $written
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function assertWrote(array $written): void
    {
        foreach ($this->isActive ? $written : [] as $change) {
            if ($change !== null && !\in_array($change->key(), $this->covered, true)) {
                throw DependencyChangedException::removal();
            }
        }
    }

    /**
     * Determine whether granting again with the expiry and reach given narrows
     * the grant held live with the expiry and reach given.
     *
     * @param  array{\DateTimeInterface|null, bool}  $held
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  bool  $includeSubtree
     * @return bool
     */
    private static function narrows(array $held, ?\DateTimeInterface $expiresAt, bool $includeSubtree): bool
    {
        $isEarlier = $expiresAt !== null && ($held[0] === null || $expiresAt < $held[0]);

        return $isEarlier || ($held[1] && !$includeSubtree);
    }

    /**
     * Return the keys of the changes, sorted, so two sets compare equal.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>  $changes
     * @return list<string>
     */
    private static function keys(array $changes): array
    {
        $keys = \array_map(static fn (RemovedGrant $change): string => $change->key(), $changes);

        \sort($keys);

        return $keys;
    }
}
