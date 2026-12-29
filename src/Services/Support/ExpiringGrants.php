<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Database\UtcDateTime;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;

/**
 * Grants that carry an optional expiry, written inside the caller's
 * transaction: a grantee's grants in one grant table and scope, or a role's
 * grants of permissions.
 *
 * A grant of what is not held stores a new row. Granting what is held with the
 * same expiry changes nothing; any other expiry is written, re-arming a grant
 * that had expired or changing a live one's. A re-arm, as a sync makes it,
 * writes only a grant that had expired and leaves a live one as it is. Each
 * write reports what it changed and the expiry, and any reach, the row carried
 * before.
 *
 * A held row is only ever reported once it is read back: one a concurrent call
 * removed between the ignored store and the read is stored afresh, once, and
 * when that leaves no row either, as a granted row deleted does, the write
 * reports nothing and writes nothing. A store an integrity constraint refuses,
 * a granted row deleted or a concurrent duplicate, rolls back to a savepoint of
 * its own, so the caller's transaction stays usable on PostgreSQL.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
abstract readonly class ExpiringGrants
{
    /** @var int How many rows one insert stores, within every driver's limit on bound values. */
    private const int ROWS_PER_INSERT = 200;

    /**
     * Grant the given row with the given expiry.
     *
     * Granting what is held with the same expiry changes nothing. Any other
     * expiry is written: a grant that had expired is re-armed, and a live
     * grant's expiry is changed. Null when no row could be written.
     *
     * @param  string  $id
     * @param  \DateTimeInterface|null  $expiresAt
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null
     */
    public function grant(string $id, ?\DateTimeInterface $expiresAt): ?GrantChange
    {
        $expiresAt = UtcDateTime::toUtc($expiresAt);
        $held      = $this->written($id, $expiresAt);

        if ($held?->outcome !== GrantOutcome::UNCHANGED || self::isSameInstant($held->previousExpiresAt, $expiresAt)) {
            return $held;
        }

        return $this->rewrite($id, $held, $expiresAt, Carbon::now('UTC'));
    }

    /**
     * Grant the given row with the given expiry unless the grantee holds it
     * already: a live grant is left as it is, and only a grant that has expired
     * is re-armed. Used by a sync, which keeps what the grantee holds.
     *
     * Whether the grant is live is judged at the instant given, else now, so a
     * sync that judged which of its rows are live at one instant, and decided
     * only those that were not, re-arms exactly those: a row live then is left
     * as it is even when it expires before it is written. Null when no row
     * could be written.
     *
     * @param  string  $id
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  \Illuminate\Support\Carbon|null  $now
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null
     */
    public function rearm(string $id, ?\DateTimeInterface $expiresAt, ?Carbon $now = null): ?GrantChange
    {
        $expiresAt = UtcDateTime::toUtc($expiresAt);
        $now ??= Carbon::now('UTC');
        $held = $this->written($id, $expiresAt);

        if ($held?->outcome !== GrantOutcome::UNCHANGED || !self::isRearmed($held, $expiresAt, $now)) {
            return $held;
        }

        return $this->rewrite($id, $held, $expiresAt, $now);
    }

    /**
     * Re-arm each of the given rows as `rearm()` does one, and return the
     * change of each, keyed by key: null for the first no row could be written
     * for, which ends the call, so a caller refuses that one, as it would have
     * had each been written alone.
     *
     * The rows among the held keys are read back together under a row lock, and
     * the others stored together. Where a concurrent call stored one of those
     * first, or removed a held one, or one was deleted, none is stored that
     * way, and each is written on its own, which tells the rows this call
     * stored from the rest.
     *
     * @param  list<string>  $ids
     * @param  list<string>  $held
     * @param  \DateTimeInterface|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null>
     *
     * @throws \Throwable
     */
    public function rearmEach(array $ids, array $held, ?\DateTimeInterface $expiresAt, Carbon $now): array
    {
        $expiresAt = UtcDateTime::toUtc($expiresAt);
        $missing   = \array_values(\array_diff($ids, $held));
        $kept      = \array_values(\array_intersect($ids, $held));
        $changes   = $kept === [] ? [] : $this->rearmHeld($kept, $expiresAt, $now);
        $ordered   = [];

        if ($missing !== [] && \count($changes) === \count($kept) && $this->storeAll($missing, $expiresAt)) {
            $changes += \array_fill_keys($missing, new GrantChange(GrantOutcome::GRANTED));
        }

        foreach ($ids as $id) {
            $ordered[$id] = $changes[$id] ?? $this->rearm($id, $expiresAt, $now);

            if ($ordered[$id] === null) {
                break;
            }
        }

        return $ordered;
    }

    /**
     * Store the row with the given expiry unless it is held already, and report
     * whether it was stored.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     */
    abstract protected function store(string $id, ?Carbon $expiresAt): bool;

    /**
     * Store every row with the given expiry, in one savepoint, and report
     * whether they were stored: all of them, or none when any is held already
     * or cannot be stored.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return bool
     *
     * @throws \Throwable
     */
    abstract protected function storeAll(array $ids, ?Carbon $expiresAt): bool;

    /**
     * Read the held rows of the keys under a row lock, keyed by key, each as a
     * write that left it as it was: its expiry and, for grants that carry one,
     * its reach. One that is not there is left out.
     *
     * @param  non-empty-list<string>  $ids
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange>
     */
    abstract protected function lockedRows(array $ids): array;

    /**
     * Write the new expiry to the held rows.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return void
     */
    abstract protected function writeExpiry(array $ids, ?Carbon $expiresAt): void;

    /**
     * Run the insert in a savepoint on the connection, and report whether it
     * stored the row: not when an integrity constraint refused it, which rolls
     * back the savepoint alone. Any other failure is thrown.
     *
     * @param  \Illuminate\Database\Connection  $connection
     * @param  \Closure(): bool  $insert
     * @return bool
     *
     * @throws \Illuminate\Database\QueryException
     * @throws \Throwable
     */
    protected static function inserted(Connection $connection, \Closure $insert): bool
    {
        try {
            return $connection->transaction($insert);
        } catch (QueryException $exception) {
            // SQLSTATE class 23: the row's only constraints are its keys.
            if (!\str_starts_with((string) $exception->getCode(), '23')) {
                throw $exception;
            }

            return false;
        }
    }

    /**
     * Insert the rows in a savepoint, a few hundred to a statement, and report
     * whether they were stored: all of them, or none when an integrity
     * constraint refused any (see `inserted()`).
     *
     * @param  \Illuminate\Database\Connection  $connection
     * @param  string  $table
     * @param  non-empty-list<array<string, mixed>>  $rows
     * @return bool
     *
     * @throws \Illuminate\Database\QueryException
     * @throws \Throwable
     */
    protected static function insertedAll(Connection $connection, string $table, array $rows): bool
    {
        return self::inserted($connection, static function () use ($connection, $table, $rows): bool {
            foreach (\array_chunk($rows, self::ROWS_PER_INSERT) as $chunk) {
                $connection->table($table)->insert($chunk);
            }

            return true;
        });
    }

    /**
     * Re-arm the held rows of the keys together, read under a row lock, and
     * return the change of each, keyed by key, leaving out any not there.
     *
     * @param  non-empty-list<string>  $ids
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @return array<array-key, \SineMacula\Laravel\Authorization\Services\Support\GrantChange>
     */
    private function rearmHeld(array $ids, ?Carbon $expiresAt, Carbon $now): array
    {
        $rows    = $this->lockedRows($ids);
        $expired = \array_filter($rows, static fn (GrantChange $row): bool => self::isRearmed($row, $expiresAt, $now));

        if ($expired === []) {
            return $rows;
        }

        $this->writeExpiry(\array_map(\strval(...), \array_keys($expired)), $expiresAt);

        return \array_replace($rows, \array_map(
            static fn (GrantChange $row): GrantChange => new GrantChange(GrantOutcome::REARMED, $row->previousExpiresAt, $row->previousReach),
            $expired,
        ));
    }

    /**
     * Store the row, else read the held row under a row lock, storing afresh,
     * once, a held row a concurrent call removed in between; null when neither
     * leaves a row.
     *
     * @param  string  $id
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null
     */
    private function written(string $id, ?Carbon $expiresAt): ?GrantChange
    {
        for ($attempt = 0; $attempt < 2; $attempt++) {
            if ($this->store($id, $expiresAt)) {
                return new GrantChange(GrantOutcome::GRANTED);
            }

            $held = \array_values($this->lockedRows([$id]))[0] ?? null;

            if ($held !== null) {
                return $held;
            }
        }

        return null;
    }

    /**
     * Write the new expiry and report the change: a re-armed grant when the
     * previous expiry had passed at the instant given, else a changed one.
     *
     * @param  string  $id
     * @param  \SineMacula\Laravel\Authorization\Services\Support\GrantChange  $held
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange
     */
    private function rewrite(string $id, GrantChange $held, ?Carbon $expiresAt, Carbon $now): GrantChange
    {
        $this->writeExpiry([$id], $expiresAt);

        $outcome = self::hasExpired($held->previousExpiresAt, $now) ? GrantOutcome::REARMED : GrantOutcome::EXPIRY_CHANGED;

        return new GrantChange($outcome, $held->previousExpiresAt, $held->previousReach);
    }

    /**
     * Determine whether a re-arm writes the held row: its grant had expired at
     * the instant given, at another instant than the new expiry.
     *
     * @param  \SineMacula\Laravel\Authorization\Services\Support\GrantChange  $held
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @return bool
     */
    private static function isRearmed(GrantChange $held, ?Carbon $expiresAt, Carbon $now): bool
    {
        return self::hasExpired($held->previousExpiresAt, $now) && !self::isSameInstant($held->previousExpiresAt, $expiresAt);
    }

    /**
     * Determine whether two expiries are the same instant, two nulls (forever)
     * included.
     *
     * @param  \Illuminate\Support\Carbon|null  $left
     * @param  \Illuminate\Support\Carbon|null  $right
     * @return bool
     */
    private static function isSameInstant(?Carbon $left, ?Carbon $right): bool
    {
        return $left?->getTimestamp() === $right?->getTimestamp();
    }

    /**
     * Determine whether an expiry has passed at the instant given: it is not
     * after it. A grant with no expiry never expires.
     *
     * @param  \Illuminate\Support\Carbon|null  $expiresAt
     * @param  \Illuminate\Support\Carbon  $now
     * @return bool
     */
    private static function hasExpired(?Carbon $expiresAt, Carbon $now): bool
    {
        return $expiresAt !== null && $expiresAt->lessThanOrEqualTo($now);
    }
}
