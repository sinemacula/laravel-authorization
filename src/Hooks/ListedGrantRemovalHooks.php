<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;

/**
 * The hooks `authorization.removal_hooks` lists, run before the hook bound on
 * the removal hook contract, wrapped and built as `ListedGrantHooks` wraps and
 * builds the grant hooks.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class ListedGrantRemovalHooks implements GrantRemovalHook
{
    /** @var \SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks|null The listed hooks, once built. */
    private ?GrantRemovalHooks $listed = null;

    /**
     * Create a new decorator running the listed hooks before the hook.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook  $hook
     */
    public function __construct(

        /** The container the listed hooks are built from. */
        private readonly Container $container,

        /** The hook the listed hooks run before. */
        private readonly GrantRemovalHook $hook,
    ) {}

    /**
     * Wrap what the contract resolved to, the extender the package registers on
     * it, leaving anything that is no removal hook as it is, for the grant
     * service to refuse.
     *
     * @param  mixed  $hook
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @return mixed
     */
    public static function around(mixed $hook, Container $container): mixed
    {
        return $hook instanceof GrantRemovalHook ? self::wrap($hook, $container) : $hook;
    }

    /**
     * Wrap the hook, unless it already is a decorator, so the listed hooks
     * never run twice.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook  $hook
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @return \SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook
     */
    public static function wrap(GrantRemovalHook $hook, Container $container): GrantRemovalHook
    {
        return $hook instanceof self ? $hook : new self($container, $hook);
    }

    /**
     * Call each listed hook with the removal, in order, then the hook, stopping
     * at the first that throws; only the hook when a decorator this one is
     * nested in already ran the listed hooks for the removal.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void
    {
        HookRunner::listedFirst(
            $removal,
            function () use ($removal): void {
                $this->listed ??= GrantRemovalHooks::fromConfig($this->container);
                $this->listed->beforeRemoval($removal);
            },
            function () use ($removal): void {
                $this->hook->beforeRemoval($removal);
            },
        );
    }
}
