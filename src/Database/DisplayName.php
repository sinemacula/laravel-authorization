<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Database;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException;

/**
 * Stores the name a role is shown under: one line of Unicode text, trimmed, and
 * null when it is blank.
 *
 * Joiners and direction marks are kept, since some scripts need them. A
 * character that overrides, embeds or isolates a text direction is refused,
 * since it can make one name read as another.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @implements \Illuminate\Contracts\Database\Eloquent\CastsAttributes<string|null, string|null>
 */
final class DisplayName implements CastsAttributes
{
    /** @var int The most characters a display name has. */
    public const int MAX_LENGTH = 255;

    /** @var string Text with nothing to see: spaces, joiners and marks alone. */
    private const string BLANK = '/^[\s\p{Z}\x{200B}-\x{200F}\x{061C}\x{2060}\x{FEFF}]*$/Du';

    /** @var string The white space at either end. */
    private const string ENDS = '/^[\s\p{Z}]+|[\s\p{Z}]+$/Du';

    /** @var string Controls, line and paragraph separators, and the characters that change a text's direction. */
    private const string REFUSED = '/[\p{Cc}\p{Zl}\p{Zp}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u';

    /**
     * Read the stored display name.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @param  string  $key
     * @param  mixed  $value
     * @param  array<string, mixed>  $attributes
     * @return string|null
     */
    #[\Override]
    public function get(Model $model, string $key, mixed $value, array $attributes): ?string
    {
        return \is_scalar($value) ? (string) $value : null;
    }

    /**
     * Return the display name as it is stored.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $model
     * @param  string  $key
     * @param  mixed  $value
     * @param  array<string, mixed>  $attributes
     * @return string|null
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException
     */
    #[\Override]
    public function set(Model $model, string $key, mixed $value, array $attributes): ?string
    {
        return self::normalize($value);
    }

    /**
     * Return the name trimmed, or null when it is blank.
     *
     * @param  mixed  $value
     * @return string|null
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException
     */
    public static function normalize(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }

        if (!\is_string($value) || !\mb_check_encoding($value, 'UTF-8')) {
            throw new InvalidDisplayNameException;
        }

        if (\preg_match(self::BLANK, $value) === 1) {
            return null;
        }

        $name = (string) \preg_replace(self::ENDS, '', $value);

        if (\mb_strlen($name, 'UTF-8') > self::MAX_LENGTH || \preg_match(self::REFUSED, $name) === 1) {
            throw new InvalidDisplayNameException;
        }

        return $name;
    }
}
