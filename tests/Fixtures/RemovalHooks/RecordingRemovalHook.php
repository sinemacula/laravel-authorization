<?php

declare(strict_types = 1);

namespace Tests\Fixtures\RemovalHooks;

use SineMacula\Laravel\Authorization\Contracts\GrantRemovalHook;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\RemovedGrant;

/**
 * A removal hook recording every removal it is handed, in order, then running
 * what a test gives it, which may throw to refuse the call.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RecordingRemovalHook implements GrantRemovalHook
{
    /** @var list<\SineMacula\Laravel\Authorization\Hooks\GrantRemoval> The removals handed to the hook, in order. */
    public array $removals = [];

    /**
     * Create a new recording hook.
     *
     * @param  (\Closure(\SineMacula\Laravel\Authorization\Hooks\GrantRemoval): void)|null  $during
     */
    public function __construct(

        /** What the hook runs once it has recorded a removal, or null for nothing. */
        private readonly ?\Closure $during = null,
    ) {}

    /**
     * Record the removal, then run what the test gave the hook.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     */
    #[\Override]
    public function beforeRemoval(GrantRemoval $removal): void
    {
        $this->removals[] = $removal;

        if ($this->during === null) {
            return;
        }

        ($this->during)($removal);
    }

    /**
     * Return each change of each removal recorded, in order, as its action,
     * target key and whether it is taken away whole.
     *
     * @return list<list<array{string, string, bool}>>
     */
    public function changes(): array
    {
        $summary = static fn (RemovedGrant $change): array => [$change->action, $change->target->id, $change->isRemoved()];

        return \array_map(static fn (GrantRemoval $removal): array => \array_map($summary, $removal->changes), $this->removals);
    }
}
