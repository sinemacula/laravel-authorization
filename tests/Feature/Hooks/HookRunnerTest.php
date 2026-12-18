<?php

declare(strict_types = 1);

namespace Tests\Feature\Hooks;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\GrantHookRecursionException;
use SineMacula\Laravel\Authorization\Exceptions\NestedGrantException;
use SineMacula\Laravel\Authorization\Exceptions\TransactionConflictException;
use SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks;
use SineMacula\Laravel\Authorization\Hooks\HookRunner;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantHooks;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantRemovalHooks;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use Tests\Concerns\ActsAsAdministrator;
use Tests\Fixtures\GrantHooks\RecordingGrantHook;
use Tests\Fixtures\RemovalHooks\GrantAndRemovalHook;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\TestCase;

/**
 * Feature tests for what the grant and removal hook phases share: resolving a
 * seam's bound hook, calling it under the recursion guard, and running the
 * listed hooks once.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(HookRunner::class)]
#[CoversClass(HookSeam::class)]
final class HookRunnerTest extends TestCase
{
    use ActsAsAdministrator;

    /**
     * Each seam resolves its own bound hook, wrapped in its own decorator once
     * hooks are listed, even for a hook implementing both contracts; nothing
     * bound, or the default composite holding none, is no hook.
     *
     * @return void
     */
    public function testEachSeamResolvesItsOwnHook(): void
    {
        $both = new GrantAndRemovalHook;

        $this->app?->instance(GrantHook::class, $both);
        $this->app?->instance(GrantRemovalHook::class, $both);

        self::assertSame([$both, $both], [HookRunner::bound(HookSeam::GRANT), HookRunner::bound(HookSeam::REMOVAL)]);

        config(['authorization.grant_hooks' => [RecordingGrantHook::class], 'authorization.removal_hooks' => [RecordingRemovalHook::class]]);

        self::assertSame(
            [ListedGrantHooks::class, ListedGrantRemovalHooks::class],
            [\get_debug_type(HookRunner::bound(HookSeam::GRANT)), \get_debug_type(HookRunner::bound(HookSeam::REMOVAL))],
        );

        config(['authorization.removal_hooks' => []]);

        $this->app?->offsetUnset(GrantHook::class);
        $this->app?->instance(GrantRemovalHook::class, new GrantRemovalHooks);

        self::assertSame([null, null], [HookRunner::bound(HookSeam::GRANT), HookRunner::bound(HookSeam::REMOVAL)]);
    }

    /**
     * Each seam names its contract, default, decorator, extender and key, and
     * is found by its contract.
     *
     * @return void
     */
    public function testEachSeamNamesItsParts(): void
    {
        $app = $this->app ?? self::fail('No application.');

        self::assertSame(['authorization.grant_hooks', 'authorization.removal_hooks'], \array_map(static fn (HookSeam $seam): string => $seam->key(), HookSeam::cases()));
        self::assertInstanceOf(ListedGrantHooks::class, (HookSeam::GRANT->extender())(new RecordingGrantHook, $app));
        self::assertInstanceOf(ListedGrantRemovalHooks::class, (HookSeam::REMOVAL->extender())(new RecordingRemovalHook, $app));
        self::assertSame([ListedGrantHooks::class, ListedGrantRemovalHooks::class], \array_map(static fn (HookSeam $seam): string => $seam->decorator(), HookSeam::cases()));
        self::assertSame(HookSeam::GRANT, HookSeam::forContract(GrantHook::class));
        self::assertNull(HookSeam::forContract(\stdClass::class));
    }

    /**
     * A hook runs under the recursion guard, lifted once it returns; a call
     * nested in another operation is refused with the seam's message, and a try
     * made again in place conflicts with the seam's conflict.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACallRunsUnderTheGuardAndRefusesNestingAndRetries(): void
    {
        $refused = false;

        HookRunner::call(HookSeam::REMOVAL, static function () use (&$refused): void {
            try {
                OperationScope::run(Operation::begin(), static fn (): bool => true);
            } catch (GrantHookRecursionException) {
                $refused = true;
            }
        });

        self::assertTrue($refused);
        self::assertTrue(OperationScope::run(Operation::begin(), static fn (): bool => true));

        foreach (['widens' => HookSeam::GRANT, 'taken away' => HookSeam::REMOVAL] as $phrase => $seam) {
            try {
                OperationScope::run(Operation::begin(), static fn () => OperationScope::run(Operation::begin(), static fn () => HookRunner::call($seam, static fn () => null)));

                self::fail('A nested call ran its hook.');
            } catch (NestedGrantException $nested) {
                self::assertStringContainsString($phrase, $nested->getMessage());
            }
        }
    }

    /**
     * A delegated try made again inside the application's transaction, after
     * another conflict, never calls the hook: it conflicts with the seam's
     * conflict, keeping the earlier one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATryMadeAgainInPlaceNeverCallsTheHook(): void
    {
        $actor = self::administrator();

        foreach ([HookSeam::GRANT, HookSeam::REMOVAL] as $seam) {
            $tries  = 0;
            $called = false;
            $work   = static function () use ($seam, &$tries, &$called): bool {
                if (++$tries === 1) {
                    throw DependencyChangedException::rows('roles');
                }

                HookRunner::call($seam, static function () use (&$called): void {
                    $called = true;
                });

                return true;
            };

            try {
                OperationScope::run(Operation::begin($actor), $work, $actor);

                self::fail('The try was made again with its hook.');
            } catch (TransactionConflictException $conflict) {
                $expected = $seam === HookSeam::GRANT ? DependencyChangedException::widening() : DependencyChangedException::removal();

                self::assertSame($expected->getMessage(), $conflict->getPrevious()?->getMessage());
                self::assertSame('The rows of [roles] a delegated decision read changed before the write.', $conflict->getPrevious()->getPrevious()?->getMessage());
            }

            self::assertFalse($called);
        }
    }

    /**
     * The listed hooks run once before the hook, the hook alone inside a run
     * for the same change, and again for a change whose run threw.
     *
     * @return void
     */
    public function testTheListedHooksRunOnceForAChange(): void
    {
        $change = new \stdClass;
        /** @var \ArrayObject<int, string> $ran */
        $ran    = new \ArrayObject;
        $listed = static function () use ($ran): void {
            $ran->append('listed');
        };

        HookRunner::listedFirst($change, $listed, static function () use ($change, $listed, $ran): void {
            HookRunner::listedFirst($change, $listed, static function () use ($ran): void {
                $ran->append('inner');
            });
        });

        try {
            HookRunner::listedFirst($change, $listed, static fn () => throw new \RuntimeException('refused'));
        } catch (\Throwable) {
            HookRunner::listedFirst($change, $listed, static function () use ($ran): void {
                $ran->append('after');
            });
        }

        self::assertSame(['listed', 'inner', 'listed', 'listed', 'after'], $ran->getArrayCopy());
    }
}
