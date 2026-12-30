<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services\Support;

use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Config\DefaultGuard;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException;
use SineMacula\Laravel\Authorization\Support\GuardScopedLookup;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Resolves the targets a sync lists, reading the rows of every name in one
 * query and, for a delegated sync, the stored rows of every model in another.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class SyncTargets
{
    /**
     * Yield the models each target names, by its place in the list: for a name,
     * every held row of it, else the row the lookup ranks first; a model as
     * given, or, for a delegated sync, its row as stored. A target that cannot
     * be resolved throws when it is reached.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  array<int, mixed>  $targets
     * @param  string|null  $guard
     * @param  list<string>  $held
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|\SineMacula\Laravel\Authorization\Support\TenantChain|null  $tenant
     * @param  \SineMacula\Laravel\Authorization\Administration\ActingContext|null  $actor
     * @return \Generator<int, non-empty-list<\Illuminate\Database\Eloquent\Model>>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownPermissionException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException
     */
    public static function resolve(
        GrantTarget $kind,
        array $targets,
        ?string $guard,
        array $held = [],
        Reference|TenantChain|null $tenant = null,
        ?ActingContext $actor = null,
    ): \Generator {
        $named  = self::named($kind, $targets, $guard, $tenant);
        $stored = $actor === null ? null : StoredRecords::each(\array_filter($targets, $kind->isTarget(...)));

        foreach ($targets as $index => $target) {
            if (\is_string($target)) {
                yield $index => self::heldOrFirst($named[$target] ?? $kind->named($target, $guard, $tenant), $held);

                continue;
            }

            $model = $kind->assertTarget($target);

            yield $index => [$stored === null ? $model : $stored[$index] ?? throw new InvalidGrantTargetException($kind->value, $model)];
        }
    }

    /**
     * Return the rows that answer each name among the targets, keyed by name,
     * read together, leaving out any to be asked alone; a policy is never
     * granted by name.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantTarget  $kind
     * @param  array<int, mixed>  $targets
     * @param  string|null  $guard
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|\SineMacula\Laravel\Authorization\Support\TenantChain|null  $tenant
     * @return array<array-key, non-empty-list<\Illuminate\Database\Eloquent\Model>>
     */
    private static function named(GrantTarget $kind, array $targets, ?string $guard, Reference|TenantChain|null $tenant): array
    {
        $names = \array_values(\array_unique(\array_filter($targets, \is_string(...))));

        if ($names === [] || $kind === GrantTarget::POLICY) {
            return [];
        }

        /** @var class-string<\Illuminate\Database\Eloquent\Model> $class */
        $class = ModelClasses::get($kind->value);

        return GuardScopedLookup::eachForGuard($class, $names, $guard ?? DefaultGuard::get(), $tenant);
    }

    /**
     * Return the rows of a name that are among the held keys, else the one row
     * the lookup ranks first, so a sync that names a row keeps every held row
     * of the name rather than swapping one for another.
     *
     * @param  non-empty-list<\Illuminate\Database\Eloquent\Model>  $rows
     * @param  list<string>  $held
     * @return non-empty-list<\Illuminate\Database\Eloquent\Model>
     */
    private static function heldOrFirst(array $rows, array $held): array
    {
        $kept = \array_values(\array_filter($rows, static fn (Model $model): bool => \in_array(GrantChanges::key($model), $held, true)));

        return $kept !== [] ? $kept : [$rows[0]];
    }
}
