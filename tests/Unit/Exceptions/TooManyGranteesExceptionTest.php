<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Exceptions\TooManyGranteesException;

/**
 * Unit tests for `TooManyGranteesException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(TooManyGranteesException::class)]
final class TooManyGranteesExceptionTest extends TestCase
{
    /**
     * The message names the limit and the number given.
     *
     * @return void
     */
    public function testTheMessageNamesTheLimitAndTheNumberGiven(): void
    {
        self::assertSame('A role grant query takes at most 250 grantees, not 251.', (new TooManyGranteesException(251, 250))->getMessage());
    }
}
