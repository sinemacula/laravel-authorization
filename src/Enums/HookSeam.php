<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Enums;

use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Hooks\GrantHooks;
use SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantHooks;
use SineMacula\Laravel\Authorization\Hooks\ListedGrantRemovalHooks;

/**
 * The hook contracts a grant call runs before it takes any lock: each is bound
 * on its contract, may have hooks listed in its config key to run first, and
 * defaults to a composite holding none.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
enum HookSeam: string
{
    /** The hooks of grants that widen an identity's scope. */
    case GRANT = 'grant_hooks';

    /** The hooks of grants taken away or narrowed. */
    case REMOVAL = 'removal_hooks';

    /**
     * Return the full config key that lists the hooks.
     *
     * @return string
     */
    public function key(): string
    {
        return 'authorization.' . $this->value;
    }

    /**
     * Return the contract the hooks implement.
     *
     * @return class-string<\SineMacula\Laravel\Authorization\Contracts\GrantHook|\SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook>
     */
    public function contract(): string
    {
        return match ($this) {
            self::GRANT   => GrantHook::class,
            self::REMOVAL => GrantRemovalHook::class,
        };
    }

    /**
     * Return the composite the package binds by default, holding no hook.
     *
     * @return class-string<\SineMacula\Laravel\Authorization\Hooks\GrantHooks|\SineMacula\Laravel\Authorization\Hooks\GrantRemovalHooks>
     */
    public function composite(): string
    {
        return match ($this) {
            self::GRANT   => GrantHooks::class,
            self::REMOVAL => GrantRemovalHooks::class,
        };
    }

    /**
     * Return the decorator that runs the listed hooks before the bound one.
     *
     * @return class-string<\SineMacula\Laravel\Authorization\Hooks\ListedGrantHooks|\SineMacula\Laravel\Authorization\Hooks\ListedGrantRemovalHooks>
     */
    public function decorator(): string
    {
        return match ($this) {
            self::GRANT   => ListedGrantHooks::class,
            self::REMOVAL => ListedGrantRemovalHooks::class,
        };
    }

    /**
     * Return the extender that wraps whatever the contract resolves to in the
     * decorator.
     *
     * @return \Closure(mixed, \Illuminate\Contracts\Container\Container): mixed
     */
    public function extender(): \Closure
    {
        return match ($this) {
            self::GRANT   => ListedGrantHooks::around(...),
            self::REMOVAL => ListedGrantRemovalHooks::around(...),
        };
    }

    /**
     * Return the seam whose hooks implement the contract, or null for none.
     *
     * @param  string  $contract
     * @return self|null
     */
    public static function forContract(string $contract): ?self
    {
        foreach (self::cases() as $seam) {
            if ($seam->contract() === $contract) {
                return $seam;
            }
        }

        return null;
    }
}
