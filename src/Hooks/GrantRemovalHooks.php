<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Authorization\Config\ConfigValue;
use SineMacula\Laravel\Authorization\Config\HookConfigValidator;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Enums\HookSeam;

/**
 * The ordered composite of removal hooks, and, holding none, the package's
 * default binding of the removal hook contract, as `GrantHooks` is for grant
 * hooks: the first hook that throws stops the rest and refuses the call.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class GrantRemovalHooks implements GrantRemovalHook
{
    /**
     * Create a new composite of the hooks, in the order they run.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook>  $hooks
     */
    public function __construct(

        /** The hooks, in the order they run. */
        private array $hooks = [],
    ) {}

    /**
     * Return the composite of the hooks `authorization.removal_hooks` lists, in
     * the order listed, each built from the container.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @return self
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function fromConfig(Container $container): self
    {
        $classes = HookConfigValidator::validate(HookSeam::REMOVAL, ConfigValue::get(HookSeam::REMOVAL->value, []));

        /** @var list<\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook> $hooks */
        $hooks = \array_map(static fn (string $class): object => $container->make($class), $classes);

        return new self($hooks);
    }

    /**
     * Call each hook with the removal, in order, stopping at the first that
     * throws.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     *
     * @throws \Throwable
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void
    {
        foreach ($this->hooks as $hook) {
            $hook->beforeRemoval($removal);
        }
    }

    /**
     * Determine whether the composite holds no hook, so calling it does
     * nothing.
     *
     * @return bool
     */
    public function isEmpty(): bool
    {
        return $this->hooks === [];
    }

    /**
     * Return the hooks, in the order they run.
     *
     * @return list<\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook>
     */
    public function hooks(): array
    {
        return $this->hooks;
    }
}
