<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;

/**
 * Unit tests for `InvalidRoleCatalogueException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(InvalidRoleCatalogueException::class)]
final class InvalidRoleCatalogueExceptionTest extends TestCase
{
    /**
     * The message names the declaration at fault and the reason.
     *
     * @return void
     */
    public function testNamesTheSourceAndTheReason(): void
    {
        $exception = new InvalidRoleCatalogueException('App\Roles', 'the id of \'admin\' must be a UUID.');

        self::assertSame('Invalid role declared by App\Roles: the id of \'admin\' must be a UUID.', $exception->getMessage());
        self::assertSame(500, $exception->getCode());
    }
}
