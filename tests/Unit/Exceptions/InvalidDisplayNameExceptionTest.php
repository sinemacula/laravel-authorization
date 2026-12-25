<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException;

/**
 * Unit tests for `InvalidDisplayNameException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(InvalidDisplayNameException::class)]
final class InvalidDisplayNameExceptionTest extends TestCase
{
    /**
     * The message says what a display name is, and the code is a 422.
     *
     * @return void
     */
    public function testTheMessageSaysWhatADisplayNameIs(): void
    {
        $exception = new InvalidDisplayNameException;

        self::assertSame(
            'Invalid display name: it must be one line of UTF-8 text without control or text direction characters, at most 255 characters.',
            $exception->getMessage(),
        );
        self::assertSame(422, $exception->getCode());
    }
}
