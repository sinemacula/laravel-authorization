<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Administration\OperationGrantee;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Services\Support\GrantChanges;
use SineMacula\Laravel\Authorization\Services\Support\SyncPlan;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The grant hook phase of a grant call: the one call point every grant that may
 * widen an identity's scope goes through, trusted and delegated alike, a
 * break-glass activation included.
 *
 * A grant call runs its work in the call's transaction (`OperationScope::run`)
 * and, before it reads or locks anything else, hands `before()` a non-locking
 * preliminary proposal of every grant it is about to write. The proposal is
 * classified (see `WideningClassifier`) and, when any grant widens, the bound
 * hook is called once with every widening grant of the call, a batch's
 * included, after the hooks the configuration lists, so every hook runs before
 * any lock and any write. Only then does the call enter the concurrency
 * protocol: it locks, reads its records again, rebuilds the grants it writes
 * and decides them, and hands them to `assertCovers()` before writing. The
 * final grants are classified again, this time with locking reads, after every
 * other lock the call takes (see
 * `Administration\DependencyPins::lockCoverage()`): the grantee's own row of
 * each grant, and the grants of the identity and its principals that applied in
 * each tenant, the evidence the hook was skipped or limited on. A locking read
 * sees the latest committed rows, whatever snapshot the transaction reads
 * otherwise, and the rows it finds cannot be revoked until the call commits. A
 * final grant that now widens with no hook run for it, because a grant the
 * classification relied on was revoked and committed meanwhile, say, aborts the
 * try with a dependency conflict: the whole call is tried again from the
 * proposal, and a hook is never called under the package's locks. Only the
 * application's own reads, the identity directory's list and the tenant tree,
 * are read as they stand.
 *
 * A call made inside a transaction the application opened is never tried again
 * there with its hook: the failed try's row locks stay held until that
 * transaction ends, on MySQL even once rolled back to the try's savepoint. A
 * coverage conflict there, and a try that would call the hook again after an
 * earlier try of the call failed there, is thrown as
 * `TransactionConflictException`, for the application to restart its
 * transaction.
 *
 * While the hook runs, every package mutation service refuses (see
 * `OperationScope::whileHookRuns()`). A grant made inside another management
 * call's work, which may already hold the package's locks, cannot run its hook
 * before every lock, so one that widens is refused with `NestedGrantException`
 * rather than written with its hook skipped. With no hook configured or bound
 * (`GrantHooks` holding none), nothing is classified, since there is nothing to
 * call; a binding of the contract to anything that does not implement it is
 * refused, never taken as none. A grant to a role widens no identity's scope
 * and is never classified either.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class WideningPhase
{
    /**
     * Create the phase of a call, inactive when no subject is given.
     *
     * @param  array{\SineMacula\Laravel\Authorization\Support\Operation, \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference}|null  $subject
     * @param  list<string>  $covered
     */
    private function __construct(

        /** The operation the call runs as and the grantee it writes for, or null when no hook runs for it. */
        private ?array $subject = null,

        /** The key of each grant the hook was called for. */
        private array $covered = [],
    ) {}

    /**
     * Classify the grants the proposal makes and, when any widens the
     * identity's scope, call the bound hook with them, before the call takes
     * any lock; return the phase, to check the call's final grants against.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \Closure(): list<\SineMacula\Laravel\Authorization\Hooks\ProposedGrant>  $propose
     * @return self
     *
     * @throws \Throwable
     */
    public static function before(Operation $operation, Model|Reference $grantee, \Closure $propose): self
    {
        $hook = HookRunner::bound(HookSeam::GRANT);

        if (!$hook instanceof GrantHook || OperationGrantee::isRole(Reference::of($grantee))) {
            return new self;
        }

        $widening = WideningClassifier::classify($operation, $grantee, $propose());

        if ($widening !== null) {
            HookRunner::call(HookSeam::GRANT, static function () use ($hook, $widening): void {
                $hook->beforeWidening($widening);
            });
        }

        return new self([$operation, $grantee], \array_map(static fn (ProposedGrant $change): string => $change->key(), $widening->changes ?? []));
    }

    /**
     * Throw a dependency conflict when a final grant of the call widens the
     * identity's scope with no hook run for it, classified with locking reads,
     * so the try is rolled back and the call tried again; with no hook run for
     * the call at all, do nothing. The proposal must read the grantee's rows it
     * relies on under the lock too (see `additions()`).
     *
     * @param  \Closure(): list<\SineMacula\Laravel\Authorization\Hooks\ProposedGrant>  $propose
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public function assertCovers(\Closure $propose): void
    {
        if ($this->subject === null) {
            return;
        }

        [$operation, $grantee] = $this->subject;

        $widening = WideningClassifier::classify($operation, $grantee, $propose(), isLocked: true);

        foreach ($widening->changes ?? [] as $change) {
            if (!\in_array($change->key(), $this->covered, true)) {
                throw DependencyChangedException::widening();
            }
        }
    }

    /**
     * Return the grants a sync proposes: each target it keeps that the grantee
     * does not hold live in the written scope, a new grant or the re-arm of an
     * expired one, with the sync's expiry, and each it holds live with the
     * other reach than its entry names (`Support\RoleReach`), with the expiry
     * the row keeps, each in the scope the plan writes it in. Any other target
     * held live is left as it is, so it proposes nothing. Asked to lock, for
     * the check after the locks, the rows held live are read under the lock.
     *
     * @param  \SineMacula\Laravel\Authorization\Services\Support\SyncPlan  $plan
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  bool  $isLocked
     * @return list<\SineMacula\Laravel\Authorization\Hooks\ProposedGrant>
     */
    public static function additions(SyncPlan $plan, ?\DateTimeInterface $expiresAt, bool $isLocked = false): array
    {
        $live      = $plan->table->liveRows($plan->kept(), isLocked: $isLocked);
        $kept      = GrantChanges::keptAsHeld($live, $plan->reaches);
        $proposals = [];

        foreach ($plan->keep as $model) {
            $id = GrantChanges::key($model);

            if (\in_array($id, $kept, true)) {
                continue;
            }

            $proposals[] = ProposedGrant::of($plan->kind, $model, $plan->scopeOf($id), GrantChanges::expiryOf($live, $id, $expiresAt));
        }

        return $proposals;
    }
}
