<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException;
use SineMacula\Laravel\Authorization\Exceptions\UnwrittenGrantException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The role, permission or policy a delegated change hands out, as stored, so
 * the change is weighed on the row it writes against, never on the model in
 * hand: a model with unsaved changes, or one read before another write changed
 * its row, would otherwise be judged on a rank, a name or a document the row
 * does not hold, while the grant is written against the row's key.
 *
 * The row is read by its key, on the write connection, outside every global
 * scope, inside the change's transaction, so it is the row as last committed
 * the write sees.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class StoredRecords
{
    /**
     * Return the target a call hands out as it is weighed and written: for a
     * delegated call, its row as stored, so the change is never judged on a
     * rank, name or document the model in hand holds but the row does not; for
     * trusted work, the model given.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return \Illuminate\Database\Eloquent\Model
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     */
    public static function forActor(GrantTarget $kind, Model $model, ?ActingContext $actor): Model
    {
        return $actor === null ? $model : self::of($kind->value, $model);
    }

    /**
     * Return the row of the model as stored, a new instance of its class,
     * refusing one whose row is gone with `InvalidGrantTargetException`.
     *
     * @template TModel of \Illuminate\Database\Eloquent\Model
     *
     * @param  string  $kind
     * @param  TModel  $model
     * @return TModel
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     */
    public static function of(string $kind, Model $model): Model
    {
        $stored = $model->newQueryWithoutScopes()->useWritePdo()->find($model->getKey());

        return $stored instanceof $model ? $stored : throw new InvalidGrantTargetException($kind, $model);
    }

    /**
     * Return the row of each saved model as stored, as `of()` reads one, by the
     * model's place in the list, read in one query for each table; one whose
     * row is gone is left out.
     *
     * @param  array<int, \Illuminate\Database\Eloquent\Model>  $models
     * @return array<int, \Illuminate\Database\Eloquent\Model>
     */
    public static function each(array $models): array
    {
        $tables = [];
        $stored = [];

        foreach ($models as $index => $model) {
            $tables[self::tableOf($model)][$index] = $model;
        }

        foreach ($tables as $given) {
            $keys = \array_map(static fn (Model $model): mixed => $model->getKey(), $given);
            $rows = \array_values($given)[0]->newQueryWithoutScopes()->useWritePdo()->findMany($keys)->getDictionary();

            foreach ($given as $index => $model) {
                /** @var int|string $key */
                $key = $model->getKey();

                // A database may match a key PHP spells otherwise.
                $row = $rows[$key] ?? $model->newQueryWithoutScopes()->useWritePdo()->find($key);

                if (!$row instanceof Model) {
                    continue;
                }

                $stored[$index] = $row;
            }
        }

        return $stored;
    }

    /**
     * Return what tells the table the model is stored in from any other: its
     * class, its connection and its table, since two models of a class may be
     * read from different ones.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @return string
     */
    public static function tableOf(Model $model): string
    {
        return \serialize([$model::class, $model->getConnection()->getName(), $model->getTable()]);
    }

    /**
     * Throw when a role, permission or policy, as the service read it, is no
     * longer its row as stored, read again under a row lock, the rows of a
     * table together: a rank, a document, a guard or an owner changed, or the
     * row is gone, between the service's read and the lock, so the operation is
     * tried again rather than decided on what the row no longer holds. Every
     * column the record and the row both hold is compared, as read from the
     * database; any other model, or a record not saved yet, is not compared.
     *
     * @param  \Illuminate\Database\Eloquent\Model  ...$records
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public static function assertUnchanged(Model ...$records): void
    {
        $isRecord = static fn (Model $record): bool => $record instanceof Role || $record instanceof Permission || $record instanceof Policy;
        $compared = \array_filter($records, static fn (Model $record): bool => $record->exists && $isRecord($record));
        $tables   = [];

        foreach ($compared as $record) {
            $tables[self::tableOf($record)][] = $record;
        }

        foreach ($tables as $stored) {
            $keys = \array_unique(\array_map(GrantChanges::key(...), $stored));

            \sort($keys, \SORT_STRING);

            $rows = $stored[0]->newQueryWithoutScopes()->useWritePdo()->whereKey($keys)->lockForUpdate()->toBase()->get()->keyBy($stored[0]->getKeyName());

            foreach ($stored as $record) {
                if (!self::holds($rows->get(GrantChanges::key($record)), $record->getRawOriginal())) {
                    throw DependencyChangedException::rows($record->getTable());
                }
            }
        }
    }

    /**
     * Give the model a caller handed a delegated change the state of the record
     * the change wrote, a fresh instance read or copied for the try that
     * committed, and return it: its attributes, as the original, and whether it
     * exists, so the caller's model reads as it would had the change been
     * written on it. A model that is the record already is returned as it is.
     *
     * @template TModel of \Illuminate\Database\Eloquent\Model
     *
     * @param  TModel  $given
     * @param  \Illuminate\Database\Eloquent\Model  $record
     * @return TModel
     */
    public static function adopt(Model $given, Model $record): Model
    {
        if ($given === $record) {
            return $given;
        }

        $given->setRawAttributes($record->getAttributes(), true);

        $given->exists             = $record->exists;
        $given->wasRecentlyCreated = $record->wasRecentlyCreated;

        return $given;
    }

    /**
     * Return the change a grant of the target to the grantee wrote, and refuse
     * one that wrote no row (null): as the target's when its row is gone, else
     * as the role's when the grantee is a role whose row is gone, else as not
     * written.
     *
     * @param  \SineMacula\Laravel\Authorization\Services\Support\GrantChange|null  $change
     * @param  string  $kind
     * @param  \Illuminate\Database\Eloquent\Model  $target
     * @param  \Illuminate\Database\Eloquent\Model|\SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @return \SineMacula\Laravel\Authorization\Services\Support\GrantChange
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnwrittenGrantException
     */
    public static function written(?GrantChange $change, string $kind, Model $target, Model|Reference $grantee): GrantChange
    {
        if ($change !== null) {
            return $change;
        }

        if (self::isGone($target)) {
            throw new InvalidGrantTargetException($kind, $target);
        }

        if ($grantee instanceof Role && self::isGone($grantee)) {
            throw new InvalidGrantTargetException('role', $grantee);
        }

        $name      = $target->getAttribute('name');
        $reference = Reference::of($grantee);

        throw new UnwrittenGrantException("grant of {$kind} '" . (\is_scalar($name) ? (string) $name : '') . "' to {$reference->type}:{$reference->id}");
    }

    /**
     * Determine whether the model's row is gone, by a locking read on the write
     * connection outside every global scope, so a delete committed since the
     * transaction began is seen.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @return bool
     */
    private static function isGone(Model $model): bool
    {
        return $model->newQueryWithoutScopes()->useWritePdo()->whereKey($model->getKey())->sharedLock()->doesntExist();
    }

    /**
     * Determine whether the row is there and holds, in every column it shares
     * with what was read, the value read.
     *
     * @param  \stdClass|null  $row
     * @param  array<string, mixed>  $read
     * @return bool
     */
    private static function holds(?\stdClass $row, array $read): bool
    {
        if ($row === null) {
            return false;
        }

        $columns = \array_intersect_key((array) $row, $read);

        return \array_filter($columns, static fn (mixed $value, string $column): bool => $read[$column] !== $value, \ARRAY_FILTER_USE_BOTH) === [];
    }
}
