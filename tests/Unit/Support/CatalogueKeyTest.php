<?php

declare(strict_types = 1);

namespace Tests\Unit\Support;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Support\CatalogueKey;

/**
 * Unit tests for `CatalogueKey`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(CatalogueKey::class)]
final class CatalogueKeyTest extends TestCase
{
    /**
     * Lower-case words joined by dots are valid.
     *
     * @param  string  $key
     * @return void
     */
    #[TestWith(['admin'])]
    #[TestWith(['platform.admin'])]
    #[TestWith(['a.b2_c-d.e'])]
    public function testAValidKeyIsAccepted(string $key): void
    {
        self::assertTrue(CatalogueKey::isValid($key));
    }

    /**
     * Anything else is not.
     *
     * @param  string  $key
     * @return void
     */
    #[TestWith([''])]
    #[TestWith(['Platform.admin'])]
    #[TestWith(['platform..admin'])]
    #[TestWith(['.admin'])]
    #[TestWith(['admin.'])]
    #[TestWith(['1admin'])]
    #[TestWith(['platform.1'])]
    #[TestWith(['platform admin'])]
    #[TestWith(["admin\n"])]
    #[TestWith(['platform:admin'])]
    #[TestWith(['platform.*'])]
    public function testAnInvalidKeyIsRefused(string $key): void
    {
        self::assertFalse(CatalogueKey::isValid($key));
    }

    /**
     * A key holds at most 191 characters.
     *
     * @return void
     */
    public function testTheLengthIsBounded(): void
    {
        self::assertTrue(CatalogueKey::isValid(\str_repeat('a', 191)));
        self::assertFalse(CatalogueKey::isValid(\str_repeat('a', 192)));
    }
}
