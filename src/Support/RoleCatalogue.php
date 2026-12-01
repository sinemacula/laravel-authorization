<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Support;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Str;
use SineMacula\Laravel\Authorization\Config\ConfigValidator;
use SineMacula\Laravel\Authorization\Config\ConfigValue;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;

/**
 * The platform system roles the application declares in code, through the
 * classes in `authorization.role_providers`, each with the declared permissions
 * it carries.
 *
 * Every declaration is checked before anything is written: a lower-case UUID
 * id, a name within the configured role model's name rules, a guard that is
 * null or a non-empty string, no id or name and guard declared twice, and every
 * permission declared, under the role's guard or guard-agnostic. The first that
 * fails is refused with `InvalidRoleCatalogueException`.
 *
 * @phpstan-type DeclaredRole array{
 *     definition: \SineMacula\Laravel\Authorization\Support\RoleDefinition,
 *     permissions: list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>
 * }
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RoleCatalogue
{
    /**
     * Create a new role catalogue.
     *
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \Illuminate\Contracts\Container\Container  $container
     */
    public function __construct(

        /** Configuration holding the providers and the role model. */
        private ConfigRepository $config,

        /** Container the providers are resolved through. */
        private Container $container,
    ) {}

    /**
     * Determine whether any role provider is configured.
     *
     * @return bool
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public function isDeclared(): bool
    {
        return $this->providers() !== [];
    }

    /**
     * Return every declared role with the permission definitions it carries,
     * read from the declared permission catalogue given.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $permissions
     * @return list<DeclaredRole>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public function roles(array $permissions): array
    {
        $declared = [];

        foreach ($permissions as $permission) {
            $declared[$permission->key()] = $permission;
        }

        $roles = $ids = $keys = [];

        foreach ($this->definitions() as [$provider, $definition]) {
            $this->assertValid($provider, $definition);

            $key = PermissionDefinition::keyOf($definition->name, $definition->guard);

            if (isset($ids[$definition->id]) || isset($keys[$key])) {
                throw new InvalidRoleCatalogueException($provider, "'{$definition->name}' ({$definition->id}) shares its id, or its name and guard, with another declared role.");
            }

            $ids[$definition->id] = $keys[$key] = true;
            $roles[]              = ['definition' => $definition, 'permissions' => self::carried($provider, $definition, $declared)];
        }

        return $roles;
    }

    /**
     * Return the configured providers, refusing a list holding an entry that is
     * not a class implementing `RoleProvider`.
     *
     * @return array<array-key, class-string<\SineMacula\Laravel\Authorization\Contracts\RoleProvider>>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private function providers(): array
    {
        return ConfigValidator::roleProviders(ConfigValue::get('role_providers', [], $this->config));
    }

    /**
     * Return the definitions every configured provider returns, each with the
     * provider that returns it.
     *
     * @return list<array{string, \SineMacula\Laravel\Authorization\Support\RoleDefinition}>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    private function definitions(): array
    {
        $definitions = [];

        foreach ($this->providers() as $provider) {
            /** @var array<mixed> $declared */
            $declared = $this->container->make($provider)->roles();

            foreach ($declared as $definition) {
                if (!$definition instanceof RoleDefinition) {
                    throw new InvalidRoleCatalogueException($provider, 'roles() must return ' . RoleDefinition::class . ' instances, got ' . \get_debug_type($definition) . '.');
                }

                $definitions[] = [$provider, $definition];
            }
        }

        return $definitions;
    }

    /**
     * Refuse a definition whose id is not a UUID, whose name breaks the
     * configured role model's name rules, or whose guard is an empty string.
     *
     * @param  string  $provider
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @return void
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    private function assertValid(string $provider, RoleDefinition $definition): void
    {
        /** @var class-string<\SineMacula\Laravel\Authorization\Models\Role> $model */
        $model = ModelClasses::get('role', $this->config);

        $reason = match (true) {
            !Str::isUuid($definition->id) || \strtolower($definition->id) !== $definition->id => "the id of '{$definition->name}' must be a UUID in lower case.",
            !$model::isValidAuthorizationName($definition->name)                              => "'{$definition->name}' is not a valid role name.",
            $definition->guard === ''                                                         => "the guard of '{$definition->name}' must be null or a non-empty string.",
            default                                                                           => null,
        };

        if ($reason !== null) {
            throw new InvalidRoleCatalogueException($provider, $reason);
        }
    }

    /**
     * Return the declared permissions the role carries, each read under the
     * role's guard, else guard-agnostic, refusing one declared for neither.
     *
     * @param  string  $provider
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  array<string, \SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $declared
     * @return list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    private static function carried(string $provider, RoleDefinition $definition, array $declared): array
    {
        $carried = [];

        foreach ($definition->permissions as $name) {
            $permission = $declared[PermissionDefinition::keyOf($name, $definition->guard)] ?? $declared[PermissionDefinition::keyOf($name, null)] ?? null;

            if ($permission === null) {
                throw new InvalidRoleCatalogueException($provider, "'{$definition->name}' carries '{$name}', which is not declared for its guard.");
            }

            $carried[$permission->key()] = $permission;
        }

        return \array_values($carried);
    }
}
