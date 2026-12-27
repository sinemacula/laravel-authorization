<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException;

/**
 * Unit tests for `CatalogueKeyProtectedException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(CatalogueKeyProtectedException::class)]
final class CatalogueKeyProtectedExceptionTest extends TestCase
{
    /**
     * The message names the role and the rule.
     *
     * @return void
     */
    public function testTheMessageNamesTheRole(): void
    {
        $exception = new CatalogueKeyProtectedException('editor');

        self::assertSame('editor', $exception->roleName);
        self::assertSame(
            'Role \'editor\' cannot be saved: only authorization:sync gives a role a catalogue key, and a role with one keeps it and stays a system role.',
            $exception->getMessage(),
        );
    }
}
