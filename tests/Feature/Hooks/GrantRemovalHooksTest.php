<?php

declare(strict_types = 1);

namespace Tests\Feature\Hooks;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\AuthorizationServiceProvider;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks;
use SineMacula\Laravel\Authorization\Hooks\HookRunner;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantRemovalHooks;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Fixtures\RemovalHooks\RecordingRemovalHook;
use Tests\Fixtures\RemovalHooks\RefusingRemovalHook;
use Tests\TestCase;

/**
 * Feature tests for the removal hooks' composite and the decorator that runs
 * the listed hooks before the bound one, and how the bound hook is resolved.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(GrantRemovalHooks::class)]
#[CoversClass(ListedGrantRemovalHooks::class)]
#[CoversClass(HookRunner::class)]
#[CoversClass(HookSeam::class)]
final class GrantRemovalHooksTest extends TestCase
{
    /**
     * The hooks run in order, and the first that throws stops the rest; an
     * empty composite does nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheHooksRunInOrderAndStopAtTheFirstThatThrows(): void
    {
        /** @var \ArrayObject<int, string> $order */
        $order  = new \ArrayObject;
        $first  = new RecordingRemovalHook(static fn () => $order->append('first'));
        $last   = new RecordingRemovalHook(static fn () => $order->append('last'));
        $hooks  = new GrantRemovalHooks([$first, new RefusingRemovalHook, $last]);
        $hooked = false;

        try {
            $hooks->beforeRemoval(self::removal());
        } catch (GrantRefusedException) {
            $hooked = true;
        }

        (new GrantRemovalHooks)->beforeRemoval(self::removal());

        self::assertTrue($hooked);
        self::assertSame(['first'], $order->getArrayCopy());
        self::assertSame([], $last->removals);
        self::assertTrue((new GrantRemovalHooks)->isEmpty());
        self::assertSame([$first], (new GrantRemovalHooks([$first]))->hooks());
    }

    /**
     * The listed hooks are validated as they are built, so a value changed
     * after boot is refused.
     *
     * @return void
     */
    public function testTheListedHooksAreValidatedAsTheyAreBuilt(): void
    {
        config(['authorization.removal_hooks' => [\stdClass::class]]);

        $this->expectException(InvalidAuthorizationConfigException::class);

        GrantRemovalHooks::fromConfig($this->app ?? self::fail('No application.'));
    }

    /**
     * With hooks listed, the bound hook resolves wrapped so they run before it,
     * once however many decorators are nested, and wrapping a decorator again
     * returns it as it is.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheListedHooksRunOnceBeforeTheBoundHook(): void
    {
        $ran   = $this->listAHook();
        $bound = new RecordingRemovalHook(static fn () => $ran->append('bound'));

        $this->app?->instance(GrantRemovalHook::class, $bound);

        $hook = HookRunner::bound(HookSeam::REMOVAL);

        self::assertInstanceOf(ListedGrantRemovalHooks::class, $hook);
        self::assertSame($hook, ListedGrantRemovalHooks::wrap($hook, $this->app ?? self::fail('No application.')));

        ListedGrantRemovalHooks::wrap($hook, $this->app)->beforeRemoval(self::removal());
        (new ListedGrantRemovalHooks($this->app, $hook))->beforeRemoval(self::removal());

        self::assertSame(['listed', 'bound', 'listed', 'bound'], $ran->getArrayCopy());
        self::assertSame('not a hook', ListedGrantRemovalHooks::around('not a hook', $this->app));
    }

    /**
     * A binding of the contract to anything that does not implement it is
     * refused rather than taken as no hook, and the default composite holding
     * none resolves to no hook at all.
     *
     * @return void
     */
    public function testTheBoundHookIsResolvedOrRefused(): void
    {
        self::assertNull(HookRunner::bound(HookSeam::REMOVAL));
        self::assertSame(HookSeam::REMOVAL, HookSeam::forContract(GrantRemovalHook::class));
        self::assertNull(HookSeam::forContract(\stdClass::class));

        $this->app?->bind(GrantRemovalHook::class, static fn (): \stdClass => new \stdClass);

        $this->expectExceptionObject(new \UnexpectedValueException('The hook bound on ' . GrantRemovalHook::class . ' resolves to stdClass, which does not implement it.'));

        HookRunner::bound(HookSeam::REMOVAL);
    }

    /**
     * List a hook that notes `listed` when it runs, register the package, and
     * return what the hooks note.
     *
     * @return \ArrayObject<int, string>
     */
    private function listAHook(): \ArrayObject
    {
        /** @var \ArrayObject<int, string> $ran */
        $ran = new \ArrayObject;

        config(['authorization.removal_hooks' => [RecordingRemovalHook::class]]);

        $this->app?->instance(RecordingRemovalHook::class, new RecordingRemovalHook(static fn () => $ran->append('listed')));

        (new AuthorizationServiceProvider($this->app ?? self::fail('No application.')))->register();

        return $ran;
    }

    /**
     * Return a removal of nothing by a trusted operation.
     *
     * @return \SineMacula\Laravel\Authorization\Hooks\GrantRemoval
     */
    private static function removal(): GrantRemoval
    {
        return GrantRemoval::of(Operation::begin(), new Reference('user', 'u1'), [], CarbonImmutable::now('UTC'));
    }
}
