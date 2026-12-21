<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Config;

use SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;

/**
 * Boot-time validator for the `authorization.mandatory_requirements` config,
 * run by `ConfigValidator`.
 *
 * The value must be a map from an action name or `fnmatch` pattern to the
 * requirement every check of a matching action must meet, written as the
 * operand of an `authentication_requirement` condition, or to null for none.
 * Anything else is refused, naming its path.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class MandatoryRequirementsConfigValidator
{
    /** @var string The config key validated. */
    public const string KEY = 'authorization.mandatory_requirements';

    /**
     * Validate the supplied `mandatory_requirements` value, throwing on the
     * first failure.
     *
     * @param  mixed  $value
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function validate(mixed $value): void
    {
        self::requirements($value);
    }

    /**
     * Return the requirement of each action pattern the value maps, in order,
     * null for none, refusing any other shape.
     *
     * @param  mixed  $value
     * @return array<string, \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function requirements(mixed $value): array
    {
        if (!\is_array($value)) {
            throw new InvalidAuthorizationConfigException(self::KEY, 'must be a map of action patterns to requirements.', expected: 'array', gotType: \get_debug_type($value));
        }

        $requirements = [];

        foreach ($value as $pattern => $operand) {
            if (!self::isPattern($pattern)) {
                throw new InvalidAuthorizationConfigException(self::KEY, "key '{$pattern}' must be an action name or pattern.");
            }

            $requirements[$pattern] = self::requirementOf($pattern, $operand);
        }

        return $requirements;
    }

    /**
     * Determine whether a key names actions: a string that is not blank, holds
     * no NUL byte and is shorter than `fnmatch()` accepts.
     *
     * @param  int|string  $key
     * @return bool
     *
     * @phpstan-assert-if-true string $key
     */
    private static function isPattern(int|string $key): bool
    {
        return \is_string($key) && \trim($key) !== '' && !\str_contains($key, "\0") && \strlen($key) < \PHP_MAXPATHLEN;
    }

    /**
     * Return the requirement the operand states for the pattern, or null for
     * none, refusing an operand that states none.
     *
     * @param  string  $pattern
     * @param  mixed  $operand
     * @return \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private static function requirementOf(string $pattern, mixed $operand): ?AuthenticationRequirement
    {
        if ($operand === null) {
            return null;
        }

        $error = AuthenticationRequirement::errorOf($operand);

        if ($error !== null) {
            throw new InvalidAuthorizationConfigException(self::KEY . ".{$pattern}", "{$error}, or null for none.");
        }

        return AuthenticationRequirement::fromOperand($operand);
    }
}
