<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Exceptions\RoleVersionMismatchException;

/**
 * Unit tests for `RoleVersionMismatchException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleVersionMismatchException::class)]
final class RoleVersionMismatchExceptionTest extends TestCase
{
    /**
     * The message names the role and both versions, or says the role is gone,
     * and the code is a 412.
     *
     * @return void
     */
    public function testTheMessageNamesTheRoleAndTheVersions(): void
    {
        $changed = new RoleVersionMismatchException('editor', 2, 3);
        $gone    = new RoleVersionMismatchException('editor', 2, null);

        self::assertSame('Role \'editor\' was expected at version 2 but is at version 3.', $changed->getMessage());
        self::assertSame('Role \'editor\' was expected at version 2 but no longer exists.', $gone->getMessage());
        self::assertSame([412, 412], [$changed->getCode(), $gone->getCode()]);
    }
}
