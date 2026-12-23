<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\BreakGlassActivations;
use SineMacula\Laravel\Authorization\Database\ComposedExpression;
use SineMacula\Laravel\Authorization\Diagnostics\PackageState;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException;
use SineMacula\Laravel\Authorization\Exceptions\TooManyPairsException;
use SineMacula\Laravel\Authorization\Exceptions\UnsupportedTenantTreeException;
use SineMacula\Laravel\Authorization\Exclusions\Support\ExclusionHoldings;
use SineMacula\Laravel\Authorization\Resolvers\GrantResolver;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;
use SineMacula\Laravel\Authorization\Reviews\Support\ActionStatements;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\HeldPermissions;
use SineMacula\Laravel\Authorization\Support\HeldRoutes;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\SubjectGrants;
use SineMacula\Laravel\Authorization\Support\TenantChain;

/**
 * Answers whether each of many subjects holds any of a list of actions anywhere
 * in a tenant's subtree, for a trusted integration: deciding who must have a
 * second factor, say.
 *
 * It reads what is stored, and authorises nothing: `check()` stays the one
 * decision path. An action is held when a live grant gives it in some tenant of
 * the subtree, whichever guard it is under:
 *
 * - a permission covering it by the held permission rules (see
 *   `HeldPermissions`), or a policy with an allow statement covering it (see
 *   `ActionStatements`), its conditions and resources unread;
 * - granted directly, or through a role, a role above it or a live break-glass
 *   activation;
 * - to the subject, or to its identity when that grants to it (see
 *   `SubjectGrants::grantingIdentity()`);
 * - in the tenant or below it, or above it or on the platform when the grant
 *   reaches in.
 *
 * Every grant on a route must hold, and every role and permission on it be
 * visible, in one tenant of the subtree together. Denies, boundaries,
 * guardrails, authentication requirements and whether the subject is active are
 * not read.
 *
 * Whatever it is asked, it runs at most two queries, both on the write
 * connection, outside the resolution cache and without a lock: one for the
 * permissions, and, while a pair is unanswered, one for the policies. The bound
 * tenant tree must implement `BulkTenantTree`. What is read into memory is the
 * permissions held that could cover an action, and the policies held, never the
 * grants.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @phpstan-import-type AskedPair from \SineMacula\Laravel\Authorization\Support\HeldRoutes
 */
final readonly class HeldActionQuery
{
    /** @var int The most pairs one call takes: SQLite joins 500 selects, two for each pair. */
    public const int MAX_PAIRS = 250;

    /**
     * Create a new held action query.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     */
    public function __construct(

        /** Container the tenant tree is read from on every call. */
        private Container $container,
    ) {}

    /**
     * Return whether the subject of each pair holds any of the actions, each
     * taken literally, in the subtree of the pair's tenant, by the pair's key.
     *
     * Every pair is answered, or the call throws. A subject's identity is read
     * as it is given, so load it first. A policy is read only while no
     * permission answers its pair, and one whose document cannot be read throws
     * `InvalidPolicyDocumentException`.
     *
     * @param  array<array-key, \SineMacula\Laravel\Authorization\Support\SubjectTenant>  $pairs
     * @param  list<string>  $actions
     * @param  \SineMacula\Laravel\Authorization\Reviews\ApplicationSelector  $application
     * @return array<array-key, bool>
     *
     * @throws \SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\TooManyPairsException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\UnsupportedTenantTreeException
     */
    public function anyWithin(array $pairs, array $actions, ApplicationSelector $application): array
    {
        PackageState::guard($this->container);

        if (\count($pairs) > self::MAX_PAIRS) {
            throw new TooManyPairsException(\count($pairs), self::MAX_PAIRS);
        }

        $tree = TenantChain::tree();

        if (!$tree instanceof BulkTenantTree) {
            throw new UnsupportedTenantTreeException($tree);
        }

        $keys  = \array_keys($pairs);
        $asked = [];

        foreach (\array_values($pairs) as $number => $pair) {
            $asked[$number] = ['tenant' => $pair->tenant, ...self::granteesOf($pair->subject)];
        }

        $held = $asked === [] || $actions === [] ? [] : self::held($asked, $actions, $application, $tree);

        return \array_combine($keys, \array_map(static fn (int $number): bool => isset($held[$number]), \array_keys($keys)));
    }

    /**
     * Return the numbers of the pairs holding any of the actions, as keys.
     *
     * @param  non-empty-array<int, AskedPair>  $asked
     * @param  non-empty-list<string>  $actions
     * @param  \SineMacula\Laravel\Authorization\Reviews\ApplicationSelector  $application
     * @param  \SineMacula\Laravel\Authorization\Contracts\BulkTenantTree  $tree
     * @return array<int, true>
     *
     * @throws \SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException
     */
    private static function held(array $asked, array $actions, ApplicationSelector $application, BulkTenantTree $tree): array
    {
        /** @var list<object{pair: int, name: string}> $rows */
        $rows = AuthorizationConnection::connection()->selectFromWriteConnection(...(new HeldRoutes($asked, $application, $tree))->permissions($actions));
        $held = [];

        foreach ($rows as $row) {
            if (isset($held[$row->pair]) || !self::covers($row->name, $actions)) {
                continue;
            }

            $held[$row->pair] = true;
        }

        $open = \array_diff_key($asked, $held);

        return $open === [] ? $held : $held + self::allowed(new HeldRoutes($open, $application, $tree), $actions);
    }

    /**
     * Determine whether the permission held covers any of the actions.
     *
     * @param  string  $name
     * @param  non-empty-list<string>  $actions
     * @return bool
     */
    private static function covers(string $name, array $actions): bool
    {
        foreach ($actions as $action) {
            if (HeldPermissions::match([$name], $action) !== null) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return the numbers of the pairs holding a policy that allows any of the
     * actions, as keys. Each pair's policies are read with their documents, so
     * a policy replaced by another meanwhile is never missed.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\HeldRoutes  $routes
     * @param  non-empty-list<string>  $actions
     * @return array<int, true>
     *
     * @throws \SineMacula\Laravel\Authorization\Evaluation\InvalidPolicyDocumentException
     */
    private static function allowed(HeldRoutes $routes, array $actions): array
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Policy> $class */
        $class = ModelClasses::get(GrantTarget::POLICY->value);
        $table = (new $class)->getTable();

        [$sql, $bindings] = $routes->policies();

        $policies = $class::query()->withoutGlobalScopes()->useWritePdo()->select([$table . '.*', 'held_policies.pair as held_pair']);

        $policies->getQuery()
            ->join(new ComposedExpression('(' . $sql . ') as held_policies'), 'held_policies.target_id', '=', $table . '.id')
            ->addBinding($bindings, 'join');

        $allows = [];
        $held   = [];

        foreach ($policies->cursor() as $policy) {
            $allows[$policy->id] ??= ActionStatements::allowsAny(GrantResolver::hydrate($policy), $actions);

            if (!$allows[$policy->id]) {
                continue;
            }

            /** @var int $pair */
            $pair = $policy->getAttribute('held_pair');

            $held[$pair] = true;
        }

        return $held;
    }

    /**
     * Return the subject and its identity when that grants to it, and which of
     * them activations count for: the subject, unless it is a machine or was
     * read as another subject's identity.
     *
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @return array{grantees: non-empty-list<\SineMacula\Laravel\Authorization\Support\Reference>, activated: \SineMacula\Laravel\Authorization\Support\Reference|null}
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     */
    private static function granteesOf(Subject $subject): array
    {
        $own      = self::referenceTo($subject->subject);
        $identity = SubjectGrants::grantingIdentity($subject);

        return [
            'grantees'  => $identity === null ? [$own] : [$own, self::referenceTo($identity)],
            'activated' => BreakGlassActivations::isIdentity($subject->subject) || ExclusionHoldings::isMachine($own) ? null : $own,
        ];
    }

    /**
     * Return the reference to the grantee, refusing one whose grants cannot be
     * read, since every pair is answered.
     *
     * @param  object  $grantee
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidGranteeException
     */
    private static function referenceTo(object $grantee): Reference
    {
        $reference = $grantee instanceof Model || $grantee instanceof Reference ? Reference::of($grantee) : null;

        return $reference === null || $reference->type === '' || $reference->id === '' ? throw new InvalidGranteeException($grantee) : $reference;
    }
}
