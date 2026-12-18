<?php

declare(strict_types = 1);

namespace Tests\Fixtures\RemovalHooks;

use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;

/**
 * A removal hook that refuses every removal it is handed, counting them.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RefusingRemovalHook implements GrantRemovalHook
{
    /** @var int How many removals the hook refused. */
    public int $refused = 0;

    /**
     * Refuse the removal.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\GrantRefusedException
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void
    {
        $this->refused++;

        throw new GrantRefusedException('Refused by the test removal hook.');
    }
}
