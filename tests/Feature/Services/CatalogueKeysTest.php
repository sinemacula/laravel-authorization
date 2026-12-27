<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Exceptions\CatalogueKeyProtectedException;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\Support\CatalogueKeys;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\TestCase;

/**
 * Feature tests for `CatalogueKeys`: only the sync gives a role a key, and a
 * role with one keeps it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(CatalogueKeys::class)]
final class CatalogueKeysTest extends TestCase
{
    use StoresDeclaredRoles;

    /** @var string The declared role's key. */
    private const string KEY = 'platform.admin';

    /**
     * A key assigned as the sync assigns it is stored, and only that key.
     *
     * @return void
     */
    public function testAnAssignedKeyIsStored(): void
    {
        $role = (new Role)->forceFill(['name' => 'admin', 'is_system' => true]);

        CatalogueKeys::assign($role, self::KEY);

        self::assertTrue($role->save());
        self::assertSame(self::KEY, $role->refresh()->catalogue_key);

        $other = (new Role)->forceFill(['name' => 'editor', 'is_system' => true]);

        CatalogueKeys::assign($other, 'platform.editor');

        $other->forceFill(['catalogue_key' => 'platform.other']);

        self::assertRefused(static fn (): bool => $other->save());
    }

    /**
     * Mass assignment ignores the key, and a role created with one forced on it
     * is refused.
     *
     * @return void
     */
    public function testACreatedRoleTakesNoKey(): void
    {
        $fillable = (new Role)->isFillable('catalogue_key');

        self::assertFalse($fillable);
        self::assertRefused(static fn (): Role => Role::query()->forceCreate(['name' => 'admin', 'is_system' => true, 'catalogue_key' => self::KEY]));
        self::assertSame(0, Role::query()->count());
    }

    /**
     * A stored role is given no key, and one with a key neither changes nor
     * loses it, nor stops being a system role, even through the override, and
     * even when the model was loaded without its key.
     *
     * @return void
     */
    public function testAStoredRoleKeepsWhatItHas(): void
    {
        $plain   = Role::query()->create(['name' => 'editor']);
        $role    = self::declaredRole(self::KEY, 'admin');
        $partial = Role::query()->select(['id', 'name', 'is_system'])->findOrFail($role->id);

        self::assertRefused(static fn (): bool => $plain->forceFill(['catalogue_key' => 'platform.editor'])->save());
        self::assertRefused(static fn (): bool => $role->forceSystem()->forceFill(['catalogue_key' => 'platform.other'])->save());
        self::assertRefused(static fn (): bool => $role->refresh()->forceSystem()->forceFill(['catalogue_key' => null])->save());
        self::assertRefused(static fn (): bool => $role->refresh()->forceSystem()->forceFill(['is_system' => false])->save());
        self::assertRefused(static fn (): bool => $partial->forceSystem()->forceFill(['is_system' => false])->save());

        self::assertSame([self::KEY, true], [$role->refresh()->catalogue_key, $role->is_system]);
        self::assertNull($plain->refresh()->catalogue_key);
    }

    /**
     * An increment, which updates with no save event, is checked as a save is.
     *
     * @return void
     */
    public function testAnIncrementIsRefusedToo(): void
    {
        $plain = Role::query()->create(['name' => 'editor', 'rank' => 1]);
        $role  = self::declaredRole(self::KEY, 'admin', ['rank' => 1]);

        self::assertRefused(static fn (): false|int => $plain->increment('rank', 1, ['catalogue_key' => 'platform.editor']));
        self::assertRefused(static fn (): false|int => $role->forceSystem()->increment('rank', 1, ['catalogue_key' => null]));
        self::assertNull($plain->refresh()->catalogue_key);
        self::assertSame(self::KEY, $role->refresh()->catalogue_key);
    }

    /**
     * An assigned key is good for one creation, of a system role.
     *
     * @return void
     */
    public function testAnAssignedKeyIsUsedOnce(): void
    {
        $role = (new Role)->forceFill(['name' => 'admin', 'is_system' => true]);

        CatalogueKeys::assign($role, self::KEY);

        $role->save();
        $role->forceSystem()->delete();

        self::assertRefused(static fn (): bool => $role->save());

        $open = new Role(['name' => 'open']);

        CatalogueKeys::assign($open, 'platform.open');

        self::assertRefused(static fn (): bool => $open->save());
        self::assertSame(0, Role::query()->count());
    }

    /**
     * Any other change to a role with a key goes through the override as
     * before, and a role without one may start or stop being a system role.
     *
     * @return void
     */
    public function testOtherChangesAreAllowed(): void
    {
        $role  = self::declaredRole(self::KEY, 'admin');
        $plain = Role::query()->create(['name' => 'editor']);

        self::assertTrue($role->forceSystem()->forceFill(['name' => 'administrator'])->save());
        self::assertTrue($plain->forceFill(['is_system' => true])->save());
        self::assertTrue($plain->forceSystem()->forceFill(['is_system' => false])->save());
        self::assertSame(self::KEY, $role->refresh()->catalogue_key);
    }

    /**
     * The key is read from the model when it was loaded with it, a role just
     * created included, and from the database when it was not, never from an
     * unsaved change.
     *
     * @return void
     */
    public function testTheStoredKeyIsRead(): void
    {
        $role    = self::declaredRole(self::KEY, 'admin');
        $partial = Role::query()->select(['id', 'name'])->findOrFail($role->id);
        $created = Role::query()->create(['name' => 'editor']);

        $role->forceFill(['catalogue_key' => 'platform.other']);

        DB::enableQueryLog();

        self::assertSame([self::KEY, null], [CatalogueKeys::of($role), CatalogueKeys::of($created)]);
        self::assertCount(0, DB::getQueryLog());
        self::assertSame(self::KEY, CatalogueKeys::of($partial));
        self::assertCount(1, DB::getQueryLog());
    }

    /**
     * Assert the save is refused.
     *
     * @param  \Closure(): mixed  $save
     * @return void
     */
    private static function assertRefused(\Closure $save): void
    {
        $refusal = null;

        try {
            $save();
        } catch (CatalogueKeyProtectedException $exception) {
            $refusal = $exception;
        }

        self::assertNotNull($refusal);
    }
}
