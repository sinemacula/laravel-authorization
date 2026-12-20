<?php

declare(strict_types = 1);

namespace Tests\Feature\Cache;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Events\RetrievingManyKeys;
use Illuminate\Cache\Events\WritingManyKeys;
use Illuminate\Cache\Repository;
use Illuminate\Events\Dispatcher;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Cache\VersionedStore;
use SineMacula\Laravel\Authorization\Exceptions\CacheWriteRefusedException;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Feature\Stubs\FailingCacheStore;
use Tests\Feature\Stubs\RecordingLogger;
use Tests\Feature\Stubs\RefusingCacheStore;
use Tests\TestCase;

/**
 * Feature tests for the persistent tier's entries and version tokens, and for a
 * store that fails.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(VersionedStore::class)]
final class VersionedStoreTest extends TestCase
{
    /**
     * Version keys name the grantee, role or policy under the prefix.
     *
     * @return void
     */
    public function testVersionKeysAreNamespaced(): void
    {
        $store = new VersionedStore(new Repository(new ArrayStore), 'authz', 300);

        self::assertSame('authz:version:grantee:user:user-1', $store->granteeKey(new Reference('user', 'user-1')));
        self::assertSame('authz:version:role:role-1', $store->roleKey('role-1'));
        self::assertSame('authz:version:policy:policy-1', $store->policyKey('policy-1'));
        self::assertSame('authz:version:role-policies', $store->rolePoliciesKey());
        self::assertSame('authz:version:resource-policies', $store->resourcePoliciesKey());
        self::assertSame('authz:version:resource-policies:posts', $store->resourcePoliciesKey('posts'));
        self::assertSame('authz:version:boundaries', $store->boundariesKey());
        self::assertSame('authz:version:guardrails', $store->guardrailsKey());
        self::assertSame('authz:version:tenant:stub_tenant:tenant-a', $store->tenantKey(new Reference('stub_tenant', 'tenant-a')));
    }

    /**
     * A '%' or ':' in a tenant's type or key is escaped, so no two tenants
     * share a version.
     *
     * @return void
     */
    public function testATenantsTypeAndKeyAreEscaped(): void
    {
        $store = new VersionedStore(new Repository(new ArrayStore), 'authz', 300);

        self::assertSame('authz:version:tenant:a%3Ab:c', $store->tenantKey(new Reference('a:b', 'c')));
        self::assertSame('authz:version:tenant:a:b%3Ac', $store->tenantKey(new Reference('a', 'b:c')));
        self::assertSame('authz:version:tenant:a%25:b%253A', $store->tenantKey(new Reference('a%', 'b%3A')));
    }

    /**
     * An entry is stored for the given number of seconds and read back.
     *
     * @return void
     */
    public function testEntriesAreStoredForTheirLifetime(): void
    {
        $repository = new Repository(new ArrayStore);
        $store      = new VersionedStore($repository, 'authz', 300);

        $store->put('entry', ['value' => ['posts:read']], 60);

        self::assertSame(['value' => ['posts:read']], $store->get('entry'));
        self::assertNull($store->get('missing'));
    }

    /**
     * Many entries are read in one read, and their recorded versions in one
     * more: an entry holds only while every version it recorded is unchanged,
     * text, and still there; a key with no entry, or one that is not an entry,
     * is left out; no keys ask the store nothing.
     *
     * @return void
     */
    public function testManyEntriesAreReadAndCheckedTogether(): void
    {
        $repository = new Repository(new ArrayStore);
        $store      = new VersionedStore($repository, 'authz', 300);
        $entry      = static fn (array $versions): array => ['versions' => $versions, 'value' => ['posts:read'], 'until' => 100];

        $repository->forever('v1', 'token-1');
        $repository->forever('v2', 'token-2');
        $repository->forever('v4', ['token-4']);

        $repository->putMany([
            'held'    => $entry(['v1' => 'token-1']),
            'both'    => $entry(['v1' => 'token-1', 'v2' => 'token-2']),
            'bumped'  => $entry(['v1' => 'token-1', 'v2' => 'old-token']),
            'evicted' => $entry(['v3' => 'token-3']),
            'listed'  => $entry(['v1' => ['token-1']]),
            'odd'     => $entry(['v4' => 'token-4']),
            'shaped'  => ['value' => ['posts:read']],
        ], 60);

        self::assertSame(['held', 'both'], \array_keys($store->entries(['held', 'both', 'bumped', 'evicted', 'listed', 'odd', 'shaped', 'missing'])));
        self::assertSame($entry(['v1' => 'token-1']), $store->entries(['held'])['held']);
        /** @var \ArrayObject<int, list<int|string>> $reads */
        $reads  = new \ArrayObject;
        $events = new Dispatcher;

        $events->listen(RetrievingManyKeys::class, static function (RetrievingManyKeys $event) use ($reads): void {
            $reads[] = \array_keys($event->keys);
        });

        $repository->setEventDispatcher($events);

        self::assertSame([], $store->entries(['missing', 'shaped']));
        self::assertSame([['missing', 'shaped']], $reads->getArrayCopy());

        $driver = new FailingCacheStore;
        $empty  = new VersionedStore(new Repository($driver), 'authz', 300);

        self::assertSame([], $empty->entries([]));
        self::assertSame(0, $driver->calls);
    }

    /**
     * Many entries are written in one write for each lifetime, and a store that
     * fails writes none, without throwing.
     *
     * @return void
     */
    public function testManyEntriesAreWrittenForEachLifetime(): void
    {
        $repository = new Repository(new ArrayStore);
        $store      = new VersionedStore($repository, 'authz', 300);

        $store->putMany([60 => ['a' => ['value' => [1]], 'b' => ['value' => [2]]], 0 => ['c' => ['value' => [3]]]]);

        self::assertSame(['value' => [1]], $repository->get('a'));
        self::assertSame(['value' => [2]], $repository->get('b'));
        self::assertNull($repository->get('c'));

        $logger = new RecordingLogger;

        $this->app?->instance('log', $logger);

        (new VersionedStore(new Repository(new FailingCacheStore), 'authz', 300))->putMany([60 => ['a' => ['value' => [1]]]]);

        self::assertCount(1, $logger->records);
    }

    /**
     * Pinning gives a token to every key that has none, keeps the tokens of
     * those that have one, and reads the same tokens back until they are
     * bumped.
     *
     * @return void
     */
    public function testPinningCreatesMissingTokensAndKeepsTheRest(): void
    {
        $repository = new Repository(new ArrayStore);
        $store      = new VersionedStore($repository, 'authz', 300);

        $repository->forever('kept', 'existing-token');

        $pinned = $store->pin(['kept', 'new']);

        self::assertNotNull($pinned);
        self::assertSame(['kept', 'new'], \array_keys($pinned));
        self::assertSame('existing-token', $pinned['kept']);
        self::assertSame(16, \strlen($pinned['new']));
        self::assertSame($pinned, $store->pin(['kept', 'new']));
        self::assertSame($pinned, $store->tokens(['kept', 'new']));
    }

    /**
     * A token given a lifetime, pinned or bumped, lapses once it ends, and
     * pinning again gives a new one; a token given none stays.
     *
     * @return void
     */
    public function testATokenLivesForTheTokenLifetime(): void
    {
        $repository = new Repository(new ArrayStore);
        $store      = new VersionedStore($repository, 'authz', 300, 60);
        $forever    = new VersionedStore($repository, 'authz', 300);
        $pinned     = $store->pin(['pinned']);
        $kept       = $forever->pin(['kept']);

        $store->bump(['bumped']);
        $this->travel(59)->seconds();

        self::assertSame($pinned, $store->tokens(['pinned']));
        self::assertIsString($store->tokens(['bumped'])['bumped'] ?? null);

        $this->travel(1)->seconds();

        self::assertSame(['pinned' => null, 'bumped' => null], $store->tokens(['pinned', 'bumped']));
        self::assertNotSame($pinned, $store->pin(['pinned']));

        $this->travel(10)->years();

        self::assertSame($kept, $forever->tokens(['kept']));
    }

    /**
     * A bump gives each key a new token, different from the one before.
     *
     * @return void
     */
    public function testBumpingReplacesTheTokens(): void
    {
        $store  = new VersionedStore(new Repository(new ArrayStore), 'authz', 300);
        $before = $store->pin(['role', 'policy']);

        $store->bump(['role', 'policy']);

        $after = $store->tokens(['role', 'policy']);

        self::assertNotNull($before);
        self::assertNotNull($after);
        self::assertNotSame($before['role'], $after['role']);
        self::assertNotSame($before['policy'], $after['policy']);
        self::assertSame($after['role'], $after['policy']);

        $store->bump([]);

        self::assertSame($after, $store->tokens(['role', 'policy']));

        $store->bump(['role']);

        self::assertNotSame($after['role'], $store->tokens(['role'])['role'] ?? null);
    }

    /**
     * A pending bump replaces the tokens with one pinning refuses, until a
     * settled bump replaces it.
     *
     * @return void
     */
    public function testAPendingTokenIsNotPinnedUntilSettled(): void
    {
        $store  = new VersionedStore(new Repository(new ArrayStore), 'authz', 300);
        $before = $store->pin(['role']);

        $store->bump(['role'], true);

        $pending = $store->tokens(['role'])['role'] ?? null;

        $store->bump(['role'], true);

        self::assertIsString($pending);
        self::assertNotSame($pending, $store->tokens(['role'])['role'] ?? null);

        $pending = $store->tokens(['role'])['role'] ?? null;

        self::assertIsString($pending);
        self::assertNotSame($before['role'] ?? null, $pending);
        self::assertNull($store->pin(['role']));
        self::assertSame(['role' => $pending], $store->tokens(['role']));

        $store->bumpQuietly(['role']);

        self::assertNotNull($store->pin(['role']));
    }

    /**
     * A pending token lapses with its own lifetime, even when settled tokens
     * have none, so a write whose settled bump never lands leaves its keys
     * uncached only for that long; the settled token that replaces it stays.
     *
     * @return void
     */
    public function testAPendingTokenLapsesWithItsLifetime(): void
    {
        $store = new VersionedStore(new Repository(new ArrayStore), 'authz', 60);

        $store->bump(['role'], true);
        $this->travel(59)->seconds();

        self::assertNull($store->pin(['role']));

        $this->travel(1)->seconds();

        self::assertNotNull($store->pin(['role']));

        $store->bump(['role'], true);
        $store->bumpQuietly(['role']);

        $settled = $store->pin(['role']);

        $this->travel(1)->years();

        self::assertNotNull($settled);
        self::assertSame($settled, $store->pin(['role']));
    }

    /**
     * A bump of no keys writes nothing, on a store that fires cache events and
     * gives tokens a lifetime.
     *
     * @return void
     */
    public function testBumpingNoKeysWritesNothing(): void
    {
        $writes     = new \ArrayObject;
        $events     = new Dispatcher;
        $repository = new Repository(new ArrayStore);

        $events->listen(WritingManyKeys::class, static function () use ($writes): void {
            $writes->append(true);
        });
        $repository->setEventDispatcher($events);

        $store = new VersionedStore($repository, 'authz', 300, 60);

        $store->bump([]);
        $store->bumpQuietly([]);

        self::assertCount(0, $writes);

        $store->bump(['role']);

        self::assertCount(1, $writes);
    }

    /**
     * A store that fails returns nothing, is written to the log channel once,
     * and is not asked again, while a strict bump still tries it and throws.
     *
     * @return void
     */
    public function testAFailingStoreIsSkippedAfterItsFirstFailure(): void
    {
        $logger = new RecordingLogger;
        $this->app?->instance('log', $logger);

        $driver = new FailingCacheStore;
        $store  = new VersionedStore(new Repository($driver), 'authz', 300);

        self::assertNull($store->get('entry'));
        self::assertSame(1, $driver->calls);

        self::assertNull($store->tokens(['key']));
        self::assertNull($store->pin(['key']));
        $store->put('entry', [], 60);
        $store->bumpQuietly(['key']);

        self::assertSame(2, $driver->calls);
        self::assertSame([
            'Authorization: the resolution cache store failed, so checks read the database for the rest of this request or job — cache unavailable',
            'Authorization: the resolution cache store failed, so checks read the database for the rest of this request or job — cache unavailable',
        ], $logger->messages());
        self::assertSame('warning', $logger->records[0]['level']);
        self::assertInstanceOf(\RuntimeException::class, $logger->records[0]['context']['exception']);

        $this->expectExceptionObject(new \RuntimeException('cache unavailable'));

        $store->bump(['key']);
    }

    /**
     * A bump the store refuses throws without disabling the store, and a quiet
     * one is written to the log channel and disables it, as a thrown failure
     * is.
     *
     * @return void
     */
    public function testARefusedBumpFailsAsAThrownOneDoes(): void
    {
        $logger = new RecordingLogger;
        $this->app?->instance('log', $logger);

        $driver = new RefusingCacheStore;
        $store  = new VersionedStore(new Repository($driver), 'authz', 300);

        $driver->refuses = false;
        $store->put('entry', ['value' => [1]], 60);
        $driver->refuses = true;

        try {
            $store->bump(['key']);
            self::fail('The refused bump was not thrown.');
        } catch (CacheWriteRefusedException $exception) {
            self::assertSame('The resolution cache store refused a write.', $exception->getMessage());
        }

        self::assertSame([], $logger->messages());
        self::assertSame(['value' => [1]], $store->get('entry'));

        $store->bumpQuietly(['key']);

        self::assertNull($store->get('entry'));
        self::assertSame([
            'Authorization: the resolution cache store failed, so checks read the database for the rest of this request or job — The resolution cache store refused a write.',
        ], $logger->messages());
        self::assertInstanceOf(CacheWriteRefusedException::class, $logger->records[0]['context']['exception']);
    }

    /**
     * An entry write the store refuses is written to the log channel and
     * disables the store, while forgetting a lapsed entry that is not there is
     * no failure.
     *
     * @return void
     */
    public function testARefusedEntryWriteIsSkippedAndLogged(): void
    {
        $logger = new RecordingLogger;
        $this->app?->instance('log', $logger);

        $driver = new RefusingCacheStore;
        $store  = new VersionedStore(new Repository($driver), 'authz', 300);

        $driver->refuses = false;
        $store->put('one', ['value' => [1]], 60);
        $store->putMany([60 => ['many' => ['value' => [2]]]]);
        $driver->refuses = true;
        $store->put('lapsed', [], 0);
        $store->putMany([0 => ['lapsed' => []]]);

        self::assertSame([], $logger->messages());
        self::assertSame(['value' => [1]], $store->get('one'));
        self::assertSame(['value' => [2]], $store->get('many'));

        $store->put('entry', [], 1);

        self::assertNull($store->get('one'));

        (new VersionedStore(new Repository($driver), 'authz', 300))->putMany([1 => ['entry' => []]]);

        self::assertCount(2, $logger->records);
        self::assertInstanceOf(CacheWriteRefusedException::class, $logger->records[0]['context']['exception']);
        self::assertInstanceOf(CacheWriteRefusedException::class, $logger->records[1]['context']['exception']);
    }

    /**
     * Pinning fails as a whole when a token cannot be read back.
     *
     * @return void
     */
    public function testPinningFailsWhenATokenCannotBeReadBack(): void
    {
        $store = new VersionedStore(new Repository(new class extends ArrayStore {
            /**
             * @imperative
             *
             * @param  mixed  $key
             * @param  mixed  $value
             * @param  mixed  $seconds
             * @return bool
             */
            #[\Override]
            public function put(mixed $key, mixed $value, mixed $seconds): bool
            {
                return false;
            }

            /**
             * @imperative
             *
             * @param  mixed  $key
             * @param  mixed  $value
             * @return bool
             */
            #[\Override]
            public function forever(mixed $key, mixed $value): bool
            {
                return false;
            }
        }), 'authz', 300);

        self::assertNull($store->pin(['key']));
        self::assertSame([], $store->pin([]));
    }
}
