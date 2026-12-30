<?php

declare(strict_types = 1);

namespace Tests\Unit\Enums;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Enums\OperationCause;

/**
 * Unit tests for `OperationCause`, what an operation followed from.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(OperationCause::class)]
final class OperationCauseTest extends TestCase
{
    /**
     * The causes and their values are stable, in declared order.
     *
     * @return void
     */
    public function testTheCausesAreStable(): void
    {
        self::assertSame(['grantee_deleted'], \array_map(static fn (OperationCause $cause): string => $cause->value, OperationCause::cases()));
    }
}
