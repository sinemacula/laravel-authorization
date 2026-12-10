<?php

declare(strict_types = 1);

namespace Tests\Integration\Administration;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\DependencyPins;
use SineMacula\Laravel\Authorization\Administration\OperationConstraints;

/**
 * Shard 4 of the escalation property of delegated administration.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(OperationConstraints::class)]
#[CoversClass(DependencyPins::class)]
final class NoEscalationShard4Test extends NoEscalationProperty
{
    /** @var int The shard of the class, from 1 to `SHARDS`. */
    protected const int SHARD = 4;
}
