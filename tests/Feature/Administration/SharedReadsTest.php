<?php

declare(strict_types = 1);

namespace Tests\Feature\Administration;

use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Administration\SharedReads;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PackagePermissions;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for what the decisions of one delegated operation read alike.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SharedReads::class)]
final class SharedReadsTest extends TestCase
{
    /**
     * While the changes are being decided the same question is read once, a
     * null answer included, and another question on its own; before, after and
     * outside a delegated operation, every read is made afresh.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAReadIsSharedOnlyWhileTheChangesAreDecided(): void
    {
        self::assertSame(3, self::readsOfThree());

        self::delegated(static function (): void {
            $shared = OperationScope::delegatedPins()->shared;

            self::assertSame(3, self::readsOfThree());

            $shared->during(static fn () => self::assertSame(2, self::readsOfThree()));

            self::assertSame(3, self::readsOfThree());

            // What the last run read is not kept for the next.
            $shared->during(static fn () => self::assertSame(2, self::readsOfThree()));
        });
    }

    /**
     * Deciding that throws still ends the sharing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARefusalEndsTheSharing(): void
    {
        self::delegated(static function (): void {
            $shared = OperationScope::delegatedPins()->shared;

            try {
                $shared->during(static fn () => throw new \RuntimeException('refused'));
            } catch (\Throwable) {
                self::assertSame([1, 2], [SharedReads::once(['q'], static fn (): int => 1), SharedReads::once(['q'], static fn (): int => 2)]);
            }
        });
    }

    /**
     * A query is read once for its text and bindings, and again for others.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAQueryIsReadOnceForItsBindings(): void
    {
        Role::query()->create(['name' => 'editor']);

        $named = static function (string $name): array {
            $query = DB::table('roles')->where('name', $name)->select('name');

            return SharedReads::rows($query, static fn (): array => $query->get()->all());
        };

        self::delegated(static function () use ($named): void {
            $editor = [(object) ['name' => 'editor']];
            $ask    = static fn () => self::assertEquals([$editor, $editor, []], [$named('editor'), $named('editor'), $named('viewer')]);

            self::assertSame(3, self::queriesOf($ask));
            self::assertSame(2, self::queriesOf(static fn () => OperationScope::delegatedPins()->shared->during($ask)));
        });
    }

    /**
     * The same query on two connections is read on each.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAQueryIsReadOnEachConnection(): void
    {
        config()->set('database.connections.elsewhere', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);

        DB::connection('elsewhere')->statement('create table roles (id varchar primary key, name varchar)');
        DB::connection('elsewhere')->table('roles')->insert(['id' => '1', 'name' => 'elsewhere']);

        $names = static function (?string $connection): array {
            $query = DB::connection($connection)->table('roles')->select('name');

            return SharedReads::rows($query, static fn (): array => $query->get()->all());
        };

        self::delegated(static function () use ($names): void {
            OperationScope::delegatedPins()->shared->during(static fn () => self::assertEquals([[], [(object) ['name' => 'elsewhere']]], [$names(null), $names('elsewhere')]));
        });
    }

    /**
     * Ask one question twice and another once, each answered null, and return
     * how many were read.
     *
     * @return int
     */
    private static function readsOfThree(): int
    {
        $reads = new \ArrayObject;

        foreach (['same', 'same', 'other'] as $question) {
            self::assertNull(SharedReads::once([$question], static function () use ($reads, $question): null {
                $reads->append($question);

                return null;
            }));
        }

        return $reads->count();
    }

    /**
     * Count the queries the call makes.
     *
     * @param  \Closure(): mixed  $call
     * @return int
     */
    private static function queriesOf(\Closure $call): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();

        $call();

        $count = \count(DB::getQueryLog());

        DB::disableQueryLog();

        return $count;
    }

    /**
     * Run the work as a delegated operation.
     *
     * @param  \Closure(): void  $work
     * @return void
     *
     * @throws \Throwable
     */
    private static function delegated(\Closure $work): void
    {
        $actor = ActingContext::for(StubGrantee::query()->create(['id' => 'actor']));

        OperationScope::run(Operation::begin($actor, [PackagePermissions::ROLE_GRANT]), static fn () => $work(), $actor);
    }
}
