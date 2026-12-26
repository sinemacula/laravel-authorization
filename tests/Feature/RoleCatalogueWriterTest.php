<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Console\Support\RoleCatalogueWriter;
use SineMacula\Laravel\Authorization\Console\Support\RoleDiffBuilder;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Events\Role\Created as RoleCreated;
use SineMacula\Laravel\Authorization\Events\Role\PermissionExpiryChanged;
use SineMacula\Laravel\Authorization\Events\Role\PermissionGranted;
use SineMacula\Laravel\Authorization\Events\Role\PermissionRevoked;
use SineMacula\Laravel\Authorization\Events\Role\Updated as RoleUpdated;
use SineMacula\Laravel\Authorization\Events\SystemOverrideUsed;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\OperationScope;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\Concerns\ReadsDispatchedEvents;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\TestCase;

/**
 * Feature tests for `RoleCatalogueWriter`, which writes the declared roles a
 * role diff adds or updates.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(RoleCatalogueWriter::class)]
final class RoleCatalogueWriterTest extends TestCase
{
    use ReadsDispatchedEvents, StoresDeclaredRoles;

    /** @var string The key of the declared role. */
    private const string KEY = 'platform.admin';

    /** @var list<class-string> The events the writes dispatch. */
    private const array EVENTS = [
        RoleCreated::class,
        RoleUpdated::class,
        PermissionGranted::class,
        PermissionExpiryChanged::class,
        PermissionRevoked::class,
        SystemOverrideUsed::class,
    ];

    /**
     * A role with no row is created as a platform system role under its
     * declared key, carrying each declared permission forever, and the change
     * to a system role's permissions is reported as an override.
     *
     * @return void
     */
    public function testARoleIsCreatedAsASystemRoleWithItsPermissions(): void
    {
        Permission::query()->create(['name' => 'posts:edit']);
        Permission::query()->create(['name' => 'posts:edit', 'guard' => 'web']);
        Permission::query()->create(['name' => 'posts:read']);

        Event::fake(self::EVENTS);

        $declared = [new PermissionDefinition('posts:edit', guard: 'web'), new PermissionDefinition('posts:read')];

        self::sync(new RoleDefinition(self::KEY, 'admin', ['posts:edit', 'posts:read'], 'web', 1, 'Administers', GrantPlacement::ROOT_TENANT), $declared);

        $role = self::stored();

        self::assertTrue(Str::isUuid($role->id));
        self::assertSame(['admin', 'web', 1, 'Administers', true, null], [$role->name, $role->guard, $role->rank, $role->description, $role->is_system, $role->tenant_type]);
        self::assertSame([GrantPlacement::ROOT_TENANT, GranteeKind::ANY], [$role->placement, $role->grantees]);
        self::assertEqualsCanonicalizing([['posts:edit', 'web', null], ['posts:read', null, null]], self::carried());
        self::assertCount(1, self::dispatchedEvents(RoleCreated::class));
        self::assertCount(2, self::dispatchedEvents(PermissionGranted::class));
        self::assertSame(['permission-change'], self::overrides());
    }

    /**
     * A role is renamed, re-ranked and re-described in place through the
     * override, and its permissions made exactly the declared ones: a missing
     * one granted, an expiring one made permanent, an extra one revoked.
     *
     * @return void
     */
    public function testARoleIsUpdatedAndItsPermissionsMadeTheDeclaredOnes(): void
    {
        $role    = self::declaredRole(self::KEY, 'admin', ['rank' => 5]);
        $expired = Permission::query()->create(['name' => 'posts:edit']);
        $extra   = Permission::query()->create(['name' => 'posts:purge']);

        Permission::query()->create(['name' => 'posts:read']);

        DB::table('role_permissions')->insert([
            ['role_id' => $role->id, 'permission_id' => $expired->id, 'expires_at' => '2000-01-01 00:00:00'],
            ['role_id' => $role->id, 'permission_id' => $extra->id, 'expires_at' => null],
        ]);

        Event::fake(self::EVENTS);

        $declared = [new PermissionDefinition('posts:edit'), new PermissionDefinition('posts:read')];

        self::sync(new RoleDefinition(self::KEY, 'administrator', ['posts:edit', 'posts:read'], rank: 1), $declared);

        self::assertSame($role->id, self::stored()->id);

        $role->refresh();

        self::assertSame(['administrator', 1, null, true], [$role->name, $role->rank, $role->description, $role->is_system]);
        self::assertEqualsCanonicalizing([['posts:edit', null, null], ['posts:read', null, null]], self::carried());
        self::assertCount(1, self::dispatchedEvents(RoleUpdated::class));
        self::assertCount(2, self::dispatchedEvents(PermissionGranted::class));
        self::assertCount(1, self::dispatchedEvents(PermissionExpiryChanged::class));
        self::assertSame(['posts:purge'], \array_map(static fn (PermissionRevoked $event): string => $event->permissionName, self::dispatchedEvents(PermissionRevoked::class)));
        self::assertSame(['rename', 'permission-change'], self::overrides());
    }

    /**
     * A role whose permissions alone differ keeps its columns, and one whose
     * columns alone differ keeps its permissions, each written alone.
     *
     * @return void
     */
    public function testOnlyWhatDiffersIsWritten(): void
    {
        $role = self::declaredRole(self::KEY, 'admin');

        Permission::query()->create(['name' => 'posts:edit']);

        Event::fake(self::EVENTS);

        self::sync(new RoleDefinition(self::KEY, 'admin', ['posts:edit']), [new PermissionDefinition('posts:edit')]);

        Event::assertNotDispatched(RoleUpdated::class);
        Event::assertDispatchedTimes(PermissionGranted::class, 1);

        Event::fake(self::EVENTS);

        self::sync(new RoleDefinition(self::KEY, 'admin', ['posts:edit'], description: 'Administers'), [new PermissionDefinition('posts:edit')]);

        self::assertSame('Administers', $role->refresh()->description);
        Event::assertDispatchedTimes(RoleUpdated::class, 1);
        Event::assertNotDispatched(PermissionGranted::class);
        self::assertSame(['modify'], self::overrides());
    }

    /**
     * A role whose limits alone differ is written with the declared ones
     * through the override.
     *
     * @return void
     */
    public function testARolesLimitsAreWrittenThroughTheOverride(): void
    {
        $role = self::declaredRole(self::KEY, 'admin');

        Event::fake(self::EVENTS);

        self::sync(new RoleDefinition(self::KEY, 'admin', placement: GrantPlacement::PLATFORM, grantees: GranteeKind::NON_MACHINE), []);

        $role->refresh();

        self::assertSame([GrantPlacement::PLATFORM, GranteeKind::NON_MACHINE], [$role->placement, $role->grantees]);
        Event::assertDispatchedTimes(RoleUpdated::class, 1);
        self::assertSame(['modify'], self::overrides());
    }

    /**
     * A role diff with nothing to add or update writes nothing.
     *
     * @return void
     */
    public function testAnUnchangedRoleIsNotWritten(): void
    {
        self::declaredRole(self::KEY, 'admin');

        Event::fake(self::EVENTS);

        self::sync(new RoleDefinition(self::KEY, 'admin'), []);

        Event::assertNothingDispatched();
    }

    /**
     * A sync of the declared roles raises the version of a role it changes, for
     * its row and for its permissions, and leaves one it does not.
     *
     * @return void
     */
    public function testACatalogueSyncRaisesTheVersionOfWhatItChanges(): void
    {
        $declared = [new PermissionDefinition('posts:edit')];

        Permission::query()->create(['name' => 'posts:edit']);

        self::sync(new RoleDefinition(self::KEY, 'editor'), []);
        self::assertSame(1, self::stored()->version);

        self::sync(new RoleDefinition(self::KEY, 'editor', ['posts:edit']), $declared);
        self::assertSame(2, self::stored()->version);

        self::sync(new RoleDefinition(self::KEY, 'writer', ['posts:edit']), $declared);
        self::assertSame(3, self::stored()->version);

        self::sync(new RoleDefinition(self::KEY, 'writer', ['posts:edit']), $declared);
        self::assertSame(3, self::stored()->version);
    }

    /**
     * Build the diff for one declaration and write it, as one operation.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\RoleDefinition  $definition
     * @param  list<\SineMacula\Laravel\Authorization\Support\PermissionDefinition>  $permissions
     * @return void
     */
    private static function sync(RoleDefinition $definition, array $permissions): void
    {
        OperationScope::run(Operation::begin(), static function () use ($definition, $permissions): void {
            (new RoleCatalogueWriter)->apply((new RoleDiffBuilder)->build([['definition' => $definition, 'permissions' => $permissions]]));
        });
    }

    /**
     * Return the declared role as stored.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function stored(): Role
    {
        return Role::query()->where('catalogue_key', self::KEY)->firstOrFail();
    }

    /**
     * Return the change each reported override allowed.
     *
     * @return list<string>
     */
    private static function overrides(): array
    {
        return \array_map(static fn (SystemOverrideUsed $event): string => $event->protectedOperation, self::dispatchedEvents(SystemOverrideUsed::class));
    }

    /**
     * Return every permission the role carries, as its name, guard and expiry.
     *
     * @return list<array{string, string|null, string|null}>
     */
    private static function carried(): array
    {
        /** @var list<array{string, string|null, string|null}> */
        return DB::table('role_permissions')
            ->join('permissions', 'permissions.id', '=', 'role_permissions.permission_id')
            ->where('role_id', self::stored()->id)
            ->get(['permissions.name', 'permissions.guard', 'role_permissions.expires_at'])
            ->map(static fn (object $row): array => \array_values((array) $row))
            ->all();
    }
}
