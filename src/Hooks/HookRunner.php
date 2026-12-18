<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Illuminate\Container\Container;
use SineMacula\Laravel\Authorization\Config\ConfigValue;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\NestedGrantException;
use SineMacula\Laravel\Authorization\Support\OperationScope;

/**
 * What the grant and removal hook phases share: resolving the bound hook of a
 * seam, calling it while every package mutation service refuses, and running
 * the listed hooks once however many decorators are nested.
 *
 * @managed-static
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class HookRunner
{
    /** @var \WeakMap<object, true>|null The changes a decorator is running its hook for, once the listed hooks have run. */
    private static ?\WeakMap $running = null;

    /**
     * Return the hook bound on the seam's contract, wrapped so the listed hooks
     * run first when the configuration lists any, or null when none is bound or
     * the bound one is the composite holding none; refuse a binding that
     * resolves to anything else, rather than call no hook.
     *
     * Laravel applies no extender to an instance it is handed after the package
     * registers, so the hook is wrapped here too, unless it already is.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\HookSeam  $seam
     * @return \SineMacula\Laravel\Authorization\Contracts\GrantHook|\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook|null
     *
     * @throws \UnexpectedValueException
     */
    public static function bound(HookSeam $seam): GrantHook|GrantRemovalHook|null
    {
        $container = Container::getInstance();
        $contract  = $seam->contract();

        if (!$container->bound($contract)) {
            return null;
        }

        // Read through the container's array access, which promises nothing of
        // what the binding resolves to, so a wrong binding is caught here.
        $hook = $container[$contract];

        if (!$hook instanceof $contract) {
            throw new \UnexpectedValueException("The hook bound on {$contract} resolves to " . \get_debug_type($hook) . ', which does not implement it.');
        }

        if (ConfigValue::get($seam->value, []) !== []) {
            $hook = self::listed($seam, $hook, $container);
        }

        $composite = $seam->composite();

        return $hook instanceof $composite && $hook->isEmpty() ? null : $hook;
    }

    /**
     * Call the seam's hook while every package mutation service refuses;
     * refuse a call made inside another management call's work, and conflict on
     * a try made again inside the application's transaction, which still holds
     * the locks the call's failed try took.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\HookSeam  $seam
     * @param  \Closure(): void  $hook
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\NestedGrantException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException
     */
    public static function call(HookSeam $seam, \Closure $hook): void
    {
        if (OperationScope::isNested()) {
            throw $seam === HookSeam::GRANT ? new NestedGrantException : NestedGrantException::removal();
        }

        $retried = OperationScope::retriedInPlace();

        if ($retried !== null) {
            throw $seam === HookSeam::GRANT ? DependencyChangedException::widening($retried) : DependencyChangedException::removal($retried);
        }

        OperationScope::whileHookRuns($hook);
    }

    /**
     * Run the listed hooks, then the hook, for the change; only the hook when a
     * decorator this one is nested in already ran the listed hooks for it. The
     * change is held only while its hook runs, weakly, so nothing is kept from
     * one call to the next.
     *
     * @param  object  $change
     * @param  \Closure(): void  $listed
     * @param  \Closure(): void  $hook
     * @return void
     */
    public static function listedFirst(object $change, \Closure $listed, \Closure $hook): void
    {
        $running = self::$running ??= new \WeakMap;

        if (isset($running[$change])) {
            $hook();

            return;
        }

        $listed();

        $running[$change] = true;

        try {
            $hook();
        } finally {
            unset($running[$change]);
        }
    }

    /**
     * Return the hook wrapped so the seam's listed hooks run first, unless it
     * already is.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\HookSeam  $seam
     * @param  \SineMacula\Laravel\Authorization\Contracts\GrantHook|\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook  $hook
     * @param  \Illuminate\Container\Container  $container
     * @return \SineMacula\Laravel\Authorization\Contracts\GrantHook|\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook
     */
    private static function listed(HookSeam $seam, GrantHook|GrantRemovalHook $hook, Container $container): GrantHook|GrantRemovalHook
    {
        return match (true) {
            $seam === HookSeam::GRANT   && $hook instanceof GrantHook        => ListedGrantHooks::wrap($hook, $container),
            $seam === HookSeam::REMOVAL && $hook instanceof GrantRemovalHook => ListedGrantRemovalHooks::wrap($hook, $container),
            default                                                          => $hook,
        };
    }
}
