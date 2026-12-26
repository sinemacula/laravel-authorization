<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Console\Support\RoleChange;
use SineMacula\Laravel\Authorization\Console\Support\RoleDiff;
use SineMacula\Laravel\Authorization\Console\Support\RoleDiffBuilder;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\Concerns\RecordsRowLocks;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\TestCase;

/**
 * Feature tests for `RoleDiffBuilder`, which compares the declared roles with
 * the stored ones.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(RoleDiffBuilder::class)]
final class RoleDiffBuilderTest extends TestCase
{
    use RecordsRowLocks, StoresDeclaredRoles;

    /** @var string The key of the declared role. */
    private const string KEY = 'platform.admin';

    /** @var string Another declared role's key. */
    private const string OTHER = 'platform.owner';

    /**
     * A declaration with no row of its key is added, with every declared
     * permission to grant.
     *
     * @return void
     */
    public function testADeclarationWithoutARowIsAdded(): void
    {
        $diff = self::build(new RoleDefinition(self::KEY, 'admin', ['posts:edit']), [new PermissionDefinition('posts:edit')]);

        self::assertCount(1, $diff->add);
        self::assertNull($diff->add[0]->row);
        self::assertSame(['posts:edit'], \array_map(static fn (PermissionDefinition $permission): string => $permission->name, $diff->add[0]->grant));
        self::assertSame([[], [], []], [$diff->update, $diff->undeclared, $diff->unchanged]);
    }

    /**
     * A row that matches its declaration, carrying exactly the declared
     * permissions forever, is unchanged.
     *
     * @return void
     */
    public function testAMatchingRowIsUnchanged(): void
    {
        $role = self::declared(self::KEY, 'admin', rank: 1, description: 'Administers');

        self::carry($role, 'posts:edit');

        $diff = self::build(new RoleDefinition(self::KEY, 'admin', ['posts:edit'], rank: 1, description: 'Administers'), [new PermissionDefinition('posts:edit')]);

        self::assertCount(1, $diff->unchanged);
        self::assertSame($role->id, $diff->unchanged[0]->row?->id);
        self::assertSame([[], []], [$diff->add, $diff->update]);
    }

    /**
     * A row is updated when its declaration renames it, or changes its rank or
     * description.
     *
     * @return void
     */
    public function testARowWhoseColumnsDifferIsUpdated(): void
    {
        self::declared(self::KEY, 'admin');

        $diff = self::build(new RoleDefinition(self::KEY, 'administrator', rank: 2), []);

        self::assertCount(1, $diff->update);
        self::assertTrue($diff->update[0]->changesRole());
        self::assertSame([[], []], [$diff->update[0]->grant, $diff->update[0]->revoke]);
    }

    /**
     * A row is updated when its declaration changes its grant limits, and
     * refused when a live grant of it breaks the new ones.
     *
     * @return void
     */
    public function testARowWhoseLimitsChangeIsUpdatedUnlessAGrantBreaksThem(): void
    {
        $role = self::declared(self::KEY, 'admin');

        DB::table('authorizable_roles')->insert(['role_id' => $role->id, 'authorizable_type' => 'user', 'authorizable_id' => '1', 'tenant_type' => 'team', 'tenant_id' => '1']);

        $diff = self::build(new RoleDefinition(self::KEY, 'admin', placement: GrantPlacement::TENANT), []);

        self::assertTrue($diff->update[0]->changesLimits());

        $this->expectException(InvalidRoleCatalogueException::class);

        self::build(new RoleDefinition(self::KEY, 'admin', placement: GrantPlacement::PLATFORM), []);
    }

    /**
     * A row's direct permissions are compared by name and guard: one missing,
     * or carried with an expiry, live or expired, is to be granted, and one the
     * declaration leaves out is to be revoked.
     *
     * @return void
     */
    public function testARowsPermissionsAreComparedWithTheDeclaredOnes(): void
    {
        $role = self::declared(self::KEY, 'admin', 'web');

        self::carry($role, 'posts:edit', expiresAt: '2000-01-01 00:00:00');
        self::carry($role, 'posts:read', expiresAt: '2099-01-01 00:00:00');
        self::carry($role, 'posts:list');
        self::carry($role, 'posts:purge');

        $declared = [
            new PermissionDefinition('posts:edit'),
            new PermissionDefinition('posts:read'),
            new PermissionDefinition('posts:list'),
            new PermissionDefinition('posts:new', guard: 'web'),
        ];

        $change = self::build(new RoleDefinition(self::KEY, 'admin', guard: 'web'), $declared)->update[0];

        self::assertFalse($change->changesRole());
        self::assertSame(['posts:edit', 'posts:read', 'posts:new'], \array_map(static fn (PermissionDefinition $permission): string => $permission->name, $change->grant));
        self::assertSame(['posts:purge'], \array_map(static fn (Permission $permission): string => $permission->name, $change->revoke));
    }

    /**
     * Only another role's permissions are left out of the comparison.
     *
     * @return void
     */
    public function testAnotherRolesPermissionsAreNotCompared(): void
    {
        self::declared(self::KEY, 'admin');

        self::carry(self::declared(self::OTHER, 'editor'), 'posts:edit');

        $diff = self::build(new RoleDefinition(self::KEY, 'admin'), []);

        self::assertCount(1, $diff->unchanged);
    }

    /**
     * Every platform system role no declaration names is listed as undeclared,
     * by name, then guard; a hand-made role or a tenant's is not.
     *
     * @return void
     */
    public function testUndeclaredSystemRolesAreListedByName(): void
    {
        self::declared(self::KEY, 'admin');
        self::declared(self::OTHER, 'zeta');
        self::declared('2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e', 'beta', 'web');
        self::declared('3c4d5e6f-7a8b-4c9d-8e1f-2a3b4c5d6e7f', 'beta');
        Role::query()->create(['name' => 'hand-made']);
        self::tenantRole('tenant-made', null);

        $diff = self::build(new RoleDefinition(self::KEY, 'admin'), []);

        self::assertSame([['beta', null], ['beta', 'web'], ['zeta', null]], \array_map(static fn (Role $row): array => [$row->name, $row->guard], $diff->undeclared));
    }

    /**
     * Return every kind of conflict with the stored roles.
     *
     * @return iterable<string, array{\Closure(): mixed, \SineMacula\Laravel\Authorization\Support\RoleDefinition, string}>
     */
    public static function conflicts(): iterable
    {
        $notSystem = 'its key belongs to a role that is not a platform system role.';
        $guard     = 'its guard differs from the stored role\'s; change a role\'s guard in a migration.';
        $taken     = 'another platform role holds the name \'admin\' for its guard.';
        $tenant    = 'a tenant role holds the name \'admin\' for an overlapping guard.';
        $admin     = new RoleDefinition(self::KEY, 'admin');
        $web       = new RoleDefinition(self::KEY, 'admin', guard: 'web');

        yield 'the key is a hand-made role\'s' => [static fn () => self::store(['name' => 'admin', 'catalogue_key' => self::KEY]), $admin, $notSystem];
        yield 'the key is a tenant role\'s' => [static fn () => self::tenantRole('admin', null, self::KEY, true), $admin, $notSystem];
        yield 'the guard changes' => [static fn () => self::declared(self::KEY, 'admin', 'web'), $admin, $guard];
        yield 'the guard is given' => [static fn () => self::declared(self::KEY, 'admin'), $web, $guard];
        yield 'another system role holds the name' => [static fn () => self::declared(self::OTHER, 'admin'), $admin, $taken];
        yield 'a hand-made role holds the name' => [static fn () => Role::query()->create(['name' => 'admin', 'guard' => 'web']), $web, $taken];
        yield 'a renamed role takes another role\'s name' => [static function (): void {
            self::declared(self::KEY, 'editor');
            self::declared(self::OTHER, 'admin');
        }, $admin, $taken];
        yield 'a tenant role holds the name for the guard' => [static fn () => self::tenantRole('admin', 'web'), $web, $tenant];
        yield 'a guard-agnostic tenant role holds the name' => [static fn () => self::tenantRole('admin', null), $web, $tenant];
        yield 'a tenant role holds the name for a guard' => [static fn () => self::tenantRole('admin', 'api'), $admin, $tenant];
        yield 'a tenant role shares a stored role\'s name' => [static function (): void {
            self::declared(self::KEY, 'admin');
            self::tenantRole('admin', null);
        }, $admin, $tenant];
        yield 'a rename takes a tenant role\'s name' => [static function (): void {
            self::declared(self::KEY, 'editor');
            self::tenantRole('admin', null);
        }, $admin, $tenant];
    }

    /**
     * A declaration the stored roles conflict with is refused, naming the
     * role's key.
     *
     * @param  \Closure(): mixed  $arrange
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  string  $reason
     * @return void
     */
    #[DataProvider('conflicts')]
    public function testAConflictingDeclarationIsRefused(\Closure $arrange, RoleDefinition $definition, string $reason): void
    {
        $arrange();

        try {
            self::build($definition, []);
            self::fail('The declaration was not refused.');
        } catch (InvalidRoleCatalogueException $exception) {
            self::assertSame('Invalid role declared by role ' . $definition->key . ': ' . $reason, $exception->getMessage());
        }
    }

    /**
     * A tenant role with the name under another guard, or with another declared
     * role's name under a guard that does not overlap, does not conflict.
     *
     * @return void
     */
    public function testATenantRoleOfAnotherGuardOrNameDoesNotConflict(): void
    {
        self::tenantRole('admin', 'api');
        self::declared(self::OTHER, 'owner', 'api');
        self::tenantRole('owner', 'web');

        $diff = (new RoleDiffBuilder)->build([
            ['definition' => new RoleDefinition(self::KEY, 'admin', guard: 'web'), 'permissions' => []],
            ['definition' => new RoleDefinition(self::OTHER, 'owner', guard: 'api'), 'permissions' => []],
        ]);

        self::assertSame(['admin'], \array_map(static fn (RoleChange $change): string => $change->definition->name, $diff->add));
        self::assertSame(['owner'], \array_map(static fn (RoleChange $change): string => $change->definition->name, $diff->unchanged));
    }

    /**
     * The declared roles are read in as many queries however many there are.
     *
     * @return void
     */
    public function testTheDeclaredRolesAreReadInAFixedNumberOfQueries(): void
    {
        $declared = [];

        foreach (\range(1, 12) as $index) {
            self::declared("team.role-{$index}", "role-{$index}");

            $declared[] = ['definition' => new RoleDefinition("team.role-{$index}", "role-{$index}"), 'permissions' => []];
        }

        DB::enableQueryLog();

        (new RoleDiffBuilder)->build([$declared[0]]);
        $one = \count(DB::getQueryLog());

        DB::flushQueryLog();

        self::assertCount(12, (new RoleDiffBuilder)->build($declared)->unchanged);
        self::assertCount($one, DB::getQueryLog());
    }

    /**
     * The rows of the declared keys, and the permissions they carry, are locked
     * before they are read.
     *
     * @return void
     */
    public function testTheDeclaredRowsAreReadUnderALock(): void
    {
        self::carry(self::declared(self::KEY, 'admin'), 'posts:edit');

        self::assertSame(['permissions', 'roles'], $this->lockedTables(static fn (): RoleDiff => self::build(new RoleDefinition(self::KEY, 'admin'), [])));
    }

    /**
     * Build the diff for one declaration.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $permissions
     * @return \SineMacula\Laravel\Authorization\Console\Support\RoleDiff
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException
     */
    private static function build(RoleDefinition $definition, array $permissions): RoleDiff
    {
        return (new RoleDiffBuilder)->build([['definition' => $definition, 'permissions' => $permissions]]);
    }

    /**
     * Store a declared role.
     *
     * @param  string  $key
     * @param  string  $name
     * @param  string|null  $guard
     * @param  int|null  $rank
     * @param  string|null  $description
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function declared(string $key, string $name, ?string $guard = null, ?int $rank = null, ?string $description = null): Role
    {
        return self::declaredRole($key, $name, ['guard' => $guard, 'rank' => $rank, 'description' => $description]);
    }

    /**
     * Store a tenant's role.
     *
     * @param  string  $name
     * @param  string|null  $guard
     * @param  string|null  $key
     * @param  bool  $isSystem
     * @return void
     */
    private static function tenantRole(string $name, ?string $guard, ?string $key = null, bool $isSystem = false): void
    {
        self::store(['name' => $name, 'guard' => $guard, 'catalogue_key' => $key, 'is_system' => $isSystem, 'tenant_type' => 'team', 'tenant_id' => '1']);
    }

    /**
     * Store a role's row as given, outside the model.
     *
     * @param  array<string, bool|string|null>  $columns
     * @return void
     */
    private static function store(array $columns): void
    {
        DB::table('roles')->insert(['id' => (string) Str::uuid(), ...$columns]);
    }

    /**
     * Give the role a platform permission directly, until the expiry or
     * forever.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  string  $name
     * @param  string|null  $expiresAt
     * @return void
     */
    private static function carry(Role $role, string $name, ?string $expiresAt = null): void
    {
        $permission = Permission::query()->firstOrCreate(['name' => $name]);

        DB::table('role_permissions')->insert(['role_id' => $role->id, 'permission_id' => $permission->id, 'expires_at' => $expiresAt]);
    }
}
