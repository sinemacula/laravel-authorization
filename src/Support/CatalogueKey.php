<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

/**
 * The rules a declared role's key follows: lower-case ASCII segments joined by
 * dots, such as `platform.admin`, each a letter followed by letters, digits,
 * underscores and hyphens, at most 191 characters in all.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class CatalogueKey
{
    /** @var int The most characters a key holds. */
    public const int MAX_LENGTH = 191;

    /** @var string The pattern a key matches. */
    private const string PATTERN = '/\A[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*\z/';

    /**
     * Determine whether the text is a valid key.
     *
     * @param  string  $key
     * @return bool
     */
    public static function isValid(string $key): bool
    {
        return \strlen($key) <= self::MAX_LENGTH && \preg_match(self::PATTERN, $key) === 1;
    }
}
