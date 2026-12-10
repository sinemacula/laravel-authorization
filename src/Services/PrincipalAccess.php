<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Services;

use Illuminate\Container\Container;
use SineMacula\Laravel\Authorization\AuthorizationManager;
use SineMacula\Laravel\Authorization\Cache\ResolutionCache;
use SineMacula\Laravel\Authorization\Config\ConfigValue;
use SineMacula\Laravel\Authorization\Diagnostics\PackageState;
use SineMacula\Laravel\Authorization\Evaluation\CheckBatch;
use SineMacula\Laravel\Authorization\Support\AuthorizationScope;

/**
 * Answers which of the principals a caller gives may take an action in a scope,
 * such as everyone who may manage a tenant's webhooks, to notify them.
 *
 * Each principal is decided exactly as `AuthorizationScope::within()` around
 * `Authorization::forUser($principal)->check()` decides it: the principal
 * becomes the subject as the bound subject resolver's `forUser()` makes it, its
 * identity, guard and credential scopes with it, and the action is decided
 * through the one decision path, so grants inherited down the tenant tree,
 * denies, boundaries, guardrails, expiry, break-glass and authentication
 * requirements count exactly as a check counts them. An
 * `insufficient_authentication` decision is no allow. Nothing is recorded: no
 * last decision, no `DecisionEvaluated` and no usage.
 *
 * The caller chooses the principals, a query of its own filtered as it needs
 * (`lazyById()` for a large one), so the answer is exact however the policy
 * store, the policy resolver and the identity directory are bound: no source of
 * an allow is enumerated, and a principal not given is never considered.
 *
 * This is a trusted service, not an endpoint for users: it tells a caller what
 * other principals may do, so its answers are never shown to a user who may not
 * see them. An answer is who may take the action as each was decided, not a
 * snapshot of one instant, and no proof of authorization: the action is still
 * authorized when it is taken.
 *
 * Asking refuses while the package is not healthy (see `PackageState`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class PrincipalAccess
{
    /**
     * Return the principals given that may take the action in the scope, on the
     * scope's resource, with the context, lazily, keyed and ordered as given, a
     * principal given twice returned twice.
     *
     * The principals are read and decided a chunk of
     * `authorization.bulk.chunk_size` at a time, in the scope, which is put in
     * place of the request's for each chunk and restored before its principals
     * are returned. What the principals share, the roles, policies and
     * guardrails they resolve to, is read once a chunk, and what a chunk
     * resolved is dropped once it is decided, so the memory a long input takes
     * stays bounded, unless the call is made inside a batch already open, which
     * keeps what it resolves until it closes, or a principal has no key, which
     * the resolution cache holds for the rest of the request or job, as it
     * holds one any check decides. A check that throws throws from the
     * iteration, after the principals of earlier chunks were returned.
     *
     * @template TKey
     * @template TPrincipal of object
     *
     * @param  iterable<TKey, TPrincipal>  $principals
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\AuthorizationScope  $scope
     * @param  array<string, mixed>  $context
     * @return \Generator<TKey, TPrincipal>
     */
    public function allowedAmong(iterable $principals, string $action, AuthorizationScope $scope, array $context = []): \Generator
    {
        PackageState::guardCurrent();

        /** @var positive-int $size */
        $size = ConfigValue::integer('bulk.chunk_size', CheckBatch::CHUNK_SIZE, 1);

        return self::allowed($principals, $action, $scope, $context, $size);
    }

    /**
     * Yield the principals allowed, deciding them a chunk at a time.
     *
     * @template TKey
     * @template TPrincipal of object
     *
     * @param  iterable<TKey, TPrincipal>  $principals
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\AuthorizationScope  $scope
     * @param  array<string, mixed>  $context
     * @param  positive-int  $size
     * @return \Generator<TKey, TPrincipal>
     */
    private static function allowed(iterable $principals, string $action, AuthorizationScope $scope, array $context, int $size): \Generator
    {
        $chunk = [];

        foreach ($principals as $key => $principal) {
            $chunk[] = [$key, $principal];

            if (\count($chunk) < $size) {
                continue;
            }

            yield from self::pairs(self::decided($chunk, $action, $scope, $context));

            $chunk = [];
        }

        if ($chunk === []) {
            return;
        }

        yield from self::pairs(self::decided($chunk, $action, $scope, $context));
    }

    /**
     * Return the pairs of the chunk whose principal may take the action, each
     * decided in the scope, which is restored, with what the resolution cache
     * held, before they are returned.
     *
     * @template TKey
     * @template TPrincipal of object
     *
     * @param  list<array{TKey, TPrincipal}>  $chunk
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Support\AuthorizationScope  $scope
     * @param  array<string, mixed>  $context
     * @return array<int, array{TKey, TPrincipal}>
     */
    private static function decided(array $chunk, string $action, AuthorizationScope $scope, array $context): array
    {
        /** @var \SineMacula\Laravel\Authorization\AuthorizationManager $manager */
        $manager = Container::getInstance()->make(AuthorizationManager::class);

        $decide = static fn (): array => $scope->within(static fn (): array => \array_filter(
            $chunk,
            static fn (array $pair): bool => $manager->forUser($pair[1])->decideQuietly($action, $scope->resource, $context)->isAllowed(),
        ));

        // Set aside, so what the chunk resolved is dropped even when the scope
        // is the request's and entering it opens no batch.
        $cache = ResolutionCache::instance();

        return $cache === null ? $decide() : $cache->batch($decide, true);
    }

    /**
     * Yield each pair's principal under its key.
     *
     * @template TKey
     * @template TPrincipal of object
     *
     * @param  array<int, array{TKey, TPrincipal}>  $pairs
     * @return \Generator<TKey, TPrincipal>
     */
    private static function pairs(array $pairs): \Generator
    {
        foreach ($pairs as [$key, $principal]) {
            yield $key => $principal;
        }
    }
}
