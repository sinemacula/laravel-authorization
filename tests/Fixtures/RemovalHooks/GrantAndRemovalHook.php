<?php

declare(strict_types = 1);

namespace Tests\Fixtures\RemovalHooks;

use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\GrantWidening;

/**
 * A hook implementing both contracts, letting everything through.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class GrantAndRemovalHook implements GrantHook, GrantRemovalHook
{
    /**
     * Let the widening through.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantWidening  $widening
     * @return void
     */
    #[\Override]
    public function beforeWidening(GrantWidening $widening): void {}

    /**
     * Let the removal through.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void {}
}
