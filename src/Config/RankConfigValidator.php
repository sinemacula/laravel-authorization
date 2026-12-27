<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Config;

use Illuminate\Contracts\Config\Repository;
use SineMacula\Laravel\Authorization\Diagnostics\Enums\IssueCode;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Support\CatalogueKey;

/**
 * Validator and reader of `authorization.rank.peer_managed_roles`, the roles
 * whose holders may grant and revoke them at their own rank (see
 * `PeerAdministration`).
 *
 * The setting is a list, empty by default, of entries each the key of a
 * declared role (see `RoleDefinition`) or an array setting exactly `name`, a
 * non-empty string, and `guard`, a non-empty string or null for a
 * guard-agnostic role. Anything else is refused, at boot and whenever the
 * setting is read, so a malformed entry never widens or narrows who may act.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RankConfigValidator
{
    /** @var string The key of the setting in the `rank` block. */
    public const string PEER_MANAGED_ROLES = 'peer_managed_roles';

    /** @var list<string> The keys each entry sets. */
    public const array ENTRY = ['name', 'guard'];

    /** @var string The path of the setting. */
    private const string PATH = 'authorization.rank.' . self::PEER_MANAGED_ROLES;

    /**
     * Return the roles the configuration lists now (the given configuration, or
     * the bound one), refusing a malformed setting.
     *
     * @param  \Illuminate\Contracts\Config\Repository|null  $config
     * @return list<array{name: non-empty-string, guard: non-empty-string|null}|string>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function peerManagedRoles(?Repository $config = null): array
    {
        return self::roles(ConfigBlock::entry(ConfigValue::block('rank', $config), self::PEER_MANAGED_ROLES, []));
    }

    /**
     * Return the roles the value lists, refusing a value that is not a list of
     * entries each a role key or setting exactly a name and a guard.
     *
     * @param  mixed  $value
     * @return list<array{name: non-empty-string, guard: non-empty-string|null}|string>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function roles(mixed $value): array
    {
        if (!\is_array($value) || !\array_is_list($value)) {
            $reason = 'expected a list of roles, got ' . ConfigValidator::describe($value) . '.';

            throw new InvalidAuthorizationConfigException(self::PATH, $reason, IssueCode::INVALID_TYPE, 'a list of roles', \get_debug_type($value));
        }

        $roles = [];

        foreach ($value as $index => $entry) {
            $path    = self::PATH . ".{$index}";
            $roles[] = \is_string($entry) ? self::key($path, $entry) : self::role($path, $entry);
        }

        return $roles;
    }

    /**
     * Return the role key under the path, refusing one no role can have.
     *
     * @param  string  $path
     * @param  string  $key
     * @return string
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private static function key(string $path, string $key): string
    {
        if (CatalogueKey::isValid($key)) {
            return $key;
        }

        $reason = 'expected a role key, such as \'platform.admin\', got ' . ConfigValidator::describe($key) . '.';

        throw new InvalidAuthorizationConfigException($path, $reason, IssueCode::INVALID_VALUE, 'a role key', $key);
    }

    /**
     * Return the entry under the path, refusing one that is not an array
     * setting exactly a non-empty name and a guard that is null or non-empty.
     *
     * @param  string  $path
     * @param  mixed  $entry
     * @return array{name: non-empty-string, guard: non-empty-string|null}
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private static function role(string $path, mixed $entry): array
    {
        $entry = ConfigBlock::of($path, $entry, self::ENTRY);

        foreach (['name' => 'a non-empty string', 'guard' => 'a non-empty string or null'] as $key => $wanted) {
            if (!\array_key_exists($key, $entry)) {
                throw new InvalidAuthorizationConfigException("{$path}.{$key}", "'{$key}' is required.", IssueCode::REQUIRED, $wanted);
            }
        }

        return ['name' => self::name("{$path}.name", $entry['name'], false), 'guard' => self::name("{$path}.guard", $entry['guard'], true)];
    }

    /**
     * Return the name, refusing one that is not a non-empty string, or null
     * where null is allowed.
     *
     * @param  string  $path
     * @param  mixed  $value
     * @param  bool  $isNullable
     * @return ($isNullable is true ? non-empty-string|null : non-empty-string)
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private static function name(string $path, mixed $value, bool $isNullable): ?string
    {
        if ((\is_string($value) && $value !== '') || ($isNullable && $value === null)) {
            return $value;
        }

        $wanted = $isNullable ? 'a non-empty string or null' : 'a non-empty string';
        $reason = "expected {$wanted}, got " . ConfigValidator::describe($value) . '.';

        throw new InvalidAuthorizationConfigException($path, $reason, IssueCode::INVALID_TYPE, $wanted, \get_debug_type($value));
    }
}
