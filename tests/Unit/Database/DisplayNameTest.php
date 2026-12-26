<?php

declare(strict_types = 1);

namespace Tests\Unit\Database;

use Illuminate\Database\Eloquent\Model;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Database\DisplayName;
use SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException;

/**
 * Unit tests for `DisplayName`, which stores one trimmed line of text.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(DisplayName::class)]
final class DisplayNameTest extends TestCase
{
    /**
     * Provide the names that are stored, each with what is stored.
     *
     * @return iterable<string, array{mixed, string|null}>
     */
    public static function storedProvider(): iterable
    {
        yield 'none' => [null, null];
        yield 'an empty string' => ['', null];
        yield 'spaces of every kind' => [" \t\n\u{00A0}\u{3000}\u{2028}", null];
        yield 'invisible marks alone' => ["\u{200B}\u{200D}\u{200E}\u{FEFF}", null];
        yield 'text as typed' => ["Responsable d'\u{00E9}quipe  (nuit) & <b>", "Responsable d'\u{00E9}quipe  (nuit) & <b>"];
        yield 'text with outer spaces' => ["\u{3000} Shift Lead\n", 'Shift Lead'];
        yield 'a zero' => ['0', '0'];
        yield 'a non-joiner' => ["\u{0645}\u{06CC}\u{200C}\u{062E}", "\u{0645}\u{06CC}\u{200C}\u{062E}"];
        yield 'a joiner' => ["\u{1F469}\u{200D}\u{1F4BB}", "\u{1F469}\u{200D}\u{1F4BB}"];
        yield 'a direction mark' => ["\u{05D0}\u{200F}!", "\u{05D0}\u{200F}!"];
        yield 'the longest name' => [\str_repeat("\u{00E9}", 255), \str_repeat("\u{00E9}", 255)];
        yield 'the longest, padded' => [' ' . \str_repeat('a', 255) . ' ', \str_repeat('a', 255)];
    }

    /**
     * A name is trimmed and otherwise kept as typed, and a blank one is none.
     *
     * @param  mixed  $given
     * @param  string|null  $stored
     * @return void
     */
    #[DataProvider('storedProvider')]
    public function testANameIsTrimmedAndABlankOneIsNone(mixed $given, ?string $stored): void
    {
        self::assertSame($stored, DisplayName::normalize($given));
    }

    /**
     * Provide the names that are refused.
     *
     * @return iterable<string, array{mixed}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'too long' => [\str_repeat("\u{00E9}", 256)];
        yield 'a line break' => ["Shift\nLead"];
        yield 'a line separator' => ["Shift\u{2028}Lead"];
        yield 'a paragraph separator' => ["Shift\u{2029}Lead"];
        yield 'a null byte' => ["Shift\0Lead"];
        yield 'a tab' => ["Shift\tLead"];
        yield 'the first embedding' => ["Shift\u{202A}Lead"];
        yield 'the last override' => ["Shift\u{202E}Lead"];
        yield 'the first isolate' => ["Shift\u{2066}Lead"];
        yield 'the last isolate' => ["Shift\u{2069}Lead"];
        yield 'text that is not UTF-8' => ["Shift \xC3"];
        yield 'a value that is no text' => [12];
    }

    /**
     * A name that is too long, breaks its line or changes a text's direction is
     * refused.
     *
     * @param  mixed  $given
     * @return void
     */
    #[DataProvider('refusedProvider')]
    public function testANameThatIsNotOneLineOfTextIsRefused(mixed $given): void
    {
        $this->expectException(InvalidDisplayNameException::class);

        DisplayName::normalize($given);
    }

    /**
     * The cast stores a name trimmed, and reads the column as text whatever
     * type the driver returns.
     *
     * @return void
     */
    public function testTheCastStoresAndReadsText(): void
    {
        $cast  = new DisplayName;
        $model = self::createStub(Model::class);

        self::assertSame('Shift Lead', $cast->set($model, 'display_name', ' Shift Lead ', []));
        self::assertNull($cast->set($model, 'display_name', null, []));
        self::assertSame('Shift Lead', $cast->get($model, 'display_name', 'Shift Lead', []));
        self::assertSame('7', $cast->get($model, 'display_name', 7, []));
        self::assertNull($cast->get($model, 'display_name', null, []));
    }
}
