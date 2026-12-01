<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Config\Repository as ConfigRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleCatalogue;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\Feature\Stubs\ConfigurableRoleProvider;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for `RoleCatalogue`, which reads and checks the roles the
 * configured providers declare.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(RoleCatalogue::class)]
#[CoversClass(RoleDefinition::class)]
final class RoleCatalogueTest extends TestCase
{
    /** @var string A role's id. */
    private const string ID = '0f5a2b1e-6c1d-4f7a-9b3e-2d4c5e6f7a8b';

    /** @var string Another role's id. */
    private const string OTHER = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';

    /**
     * Declare the configurable provider, emptied.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        ConfigurableRoleProvider::$roles = [];

        $this->config()->set('authorization.role_providers', [ConfigurableRoleProvider::class]);
    }

    /**
     * Roles are declared only while a provider is configured.
     *
     * @return void
     */
    public function testRolesAreDeclaredWhileAProviderIsConfigured(): void
    {
        self::assertTrue(self::catalogue()->isDeclared());

        $this->config()->set('authorization.role_providers', []);

        self::assertFalse(self::catalogue()->isDeclared());
    }

    /**
     * Each declared role carries the declared permission of each name under its
     * guard, else the guard-agnostic one, once each.
     *
     * @return void
     */
    public function testEachRoleCarriesTheDeclaredPermissionsForItsGuard(): void
    {
        $agnostic = new PermissionDefinition('posts:read');
        $web      = new PermissionDefinition('posts:edit', guard: 'web');
        $edit     = new PermissionDefinition('posts:edit');

        ConfigurableRoleProvider::$roles = [
            new RoleDefinition(self::ID, 'admin', ['posts:edit', 'posts:read', 'posts:edit'], 'web'),
            new RoleDefinition(self::OTHER, 'admin', ['posts:edit']),
        ];

        $roles = self::catalogue()->roles([$agnostic, $edit, $web]);

        self::assertSame([ConfigurableRoleProvider::$roles[0], ConfigurableRoleProvider::$roles[1]], \array_column($roles, 'definition'));
        self::assertSame([[$web, $agnostic], [$edit]], \array_column($roles, 'permissions'));
    }

    /**
     * Return every way a declaration breaks the rules.
     *
     * @return iterable<string, array{list<mixed>, list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>, string}>
     */
    public static function refusals(): iterable
    {
        $shared = '\'admin\' (' . self::OTHER . ') shares its id, or its name and guard, with another declared role.';

        yield 'not a definition' => [['admin'], [], 'roles() must return ' . RoleDefinition::class . ' instances, got string.'];
        yield 'an id that is no UUID' => [[new RoleDefinition('admin-1', 'admin')], [], 'the id of \'admin\' must be a UUID in lower case.'];
        yield 'an id in upper case' => [[new RoleDefinition(\strtoupper(self::ID), 'admin')], [], 'the id of \'admin\' must be a UUID in lower case.'];
        yield 'an invalid name' => [[new RoleDefinition(self::ID, 'an admin')], [], '\'an admin\' is not a valid role name.'];
        yield 'an empty guard' => [[new RoleDefinition(self::ID, 'admin', guard: '')], [], 'the guard of \'admin\' must be null or a non-empty string.'];
        yield 'an id declared twice' => [[new RoleDefinition(self::OTHER, 'editor'), new RoleDefinition(self::OTHER, 'admin')], [], $shared];
        yield 'a name declared twice for a guard' => [[new RoleDefinition(self::ID, 'admin', guard: 'web'), new RoleDefinition(self::OTHER, 'admin', guard: 'web')], [], $shared];
        yield 'an undeclared permission' => [[new RoleDefinition(self::ID, 'admin', ['posts:edit'])], [], '\'admin\' carries \'posts:edit\', which is not declared for its guard.'];
        yield 'a permission of another guard' => [
            [new RoleDefinition(self::ID, 'admin', ['posts:edit'])],
            [new PermissionDefinition('posts:edit', guard: 'web')],
            '\'admin\' carries \'posts:edit\', which is not declared for its guard.',
        ];
    }

    /**
     * A declaration that breaks the rules is refused, naming its provider.
     *
     * @param  list<mixed>  $roles
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $permissions
     * @param  string  $reason
     * @return void
     */
    #[DataProvider('refusals')]
    public function testADeclarationThatBreaksTheRulesIsRefused(array $roles, array $permissions, string $reason): void
    {
        ConfigurableRoleProvider::$roles = $roles;

        try {
            self::catalogue()->roles($permissions);
            self::fail('The declaration was not refused.');
        } catch (InvalidRoleCatalogueException $exception) {
            self::assertSame('Invalid role declared by ' . ConfigurableRoleProvider::class . ': ' . $reason, $exception->getMessage());
        }
    }

    /**
     * A provider that is not a class implementing `RoleProvider` is refused
     * before any is resolved.
     *
     * @return void
     */
    public function testAnInvalidProviderIsRefused(): void
    {
        $this->config()->set('authorization.role_providers', [StubGrantee::class]);

        $this->expectException(InvalidAuthorizationConfigException::class);

        self::catalogue()->roles([]);
    }

    /**
     * Return the catalogue as the container builds it.
     *
     * @return \SineMacula\Laravel\Authorization\Support\RoleCatalogue
     */
    private static function catalogue(): RoleCatalogue
    {
        return app(RoleCatalogue::class);
    }

    /**
     * Return the configuration.
     *
     * @return \Illuminate\Config\Repository
     */
    private function config(): ConfigRepository
    {
        /** @var \Illuminate\Config\Repository */
        return $this->app?->make(ConfigRepository::class);
    }
}
