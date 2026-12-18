<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Config;

use SineMacula\Laravel\Authorization\Diagnostics\Enums\IssueCode;
use SineMacula\Laravel\Authorization\Enums\HookSeam;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Support\ClassName;

/**
 * Boot-time validator for the `authorization.grant_hooks` and
 * `authorization.removal_hooks` configs, run by `ConfigValidator`.
 *
 * Each value must be a list of class names, in the order the hooks run, each an
 * existing class implementing the seam's contract, and each listed once,
 * whatever the case of its name and with or without a leading backslash: a hook
 * listed twice would run twice for one call. An empty list, the default, binds
 * a composite that does nothing. Keys other than a list's are refused, so a map
 * whose order a reader might misjudge fails at boot.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class HookConfigValidator
{
    /**
     * Validate the supplied list of the seam's hooks, throwing on the first
     * failure, and return the classes it lists. The listed hooks are read
     * through here at run time too, before any is built, so a value changed
     * after boot is refused there, never cast.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\HookSeam  $seam
     * @param  mixed  $config
     * @return list<class-string>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function validate(HookSeam $seam, mixed $config): array
    {
        if (!\is_array($config) || !\array_is_list($config)) {
            $reason = 'expected a list of class names, got ' . \get_debug_type($config) . '.';

            throw new InvalidAuthorizationConfigException($seam->key(), $reason, IssueCode::INVALID_TYPE, 'a list of class names', \get_debug_type($config));
        }

        $seen = [];

        foreach ($config as $index => $class) {
            $seen = self::entry($seam, $index, $class, $seen);
        }

        /** @var list<class-string> */
        return $config;
    }

    /**
     * Return the names of the hooks seen, the entry's added, refusing an entry
     * that does not name a class implementing the seam's contract or names one
     * listed before it.
     *
     * @param  \SineMacula\Laravel\Authorization\Enums\HookSeam  $seam
     * @param  int  $index
     * @param  mixed  $class
     * @param  array<string, true>  $seen
     * @return array<string, true>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function entry(HookSeam $seam, int $index, mixed $class, array $seen): array
    {
        ImplementationConfigValidator::validate($seam->key() . ".{$index}", $class, $seam->contract(), 'expected a class-string, got null.');

        // PHP names one class whatever the case, with or without a leading
        // backslash, so a duplicate is told by its normalised name.
        $name = ClassName::normalise($class);

        if (isset($seen[$name])) {
            $reason = "class '{$class}' is listed more than once.";

            throw new InvalidAuthorizationConfigException($seam->key() . ".{$index}", $reason, IssueCode::DUPLICATE, 'a class listed once', 'string');
        }

        $seen[$name] = true;

        return $seen;
    }
}
