<?php

declare(strict_types = 1);

namespace Tests\Integration\Catalogue;

use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Console\SyncPermissionsCommand;
use SineMacula\Laravel\Authorization\Events\Role\Created as RoleCreated;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\Concerns\RacesAnotherSession;
use Tests\Feature\Stubs\ConfigurablePermissionProvider;
use Tests\Feature\Stubs\ConfigurableRoleProvider;
use Tests\TestCase;

/**
 * Races two first syncs on a real database.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SyncPermissionsCommand::class)]
final class ConcurrentSyncTest extends TestCase
{
    use RacesAnotherSession;

    /** @var list<string> The tables the race writes, in the order they are emptied. */
    private const array TABLES = ['role_permissions', 'roles', 'permissions'];

    /**
     * A sync that meets what another first sync committed after it read the
     * catalogue starts again, and finds the other's rows.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheLoserOfTwoFirstSyncsFindsTheOthersRows(): void
    {
        $this->raceOrSkip(self::TABLES, static function (): void {
            config([
                'authorization.permission_providers' => [ConfigurablePermissionProvider::class],
                'authorization.role_providers'       => [ConfigurableRoleProvider::class],
            ]);

            ConfigurablePermissionProvider::$permissions = [new PermissionDefinition('posts:edit')];
            ConfigurableRoleProvider::$roles             = [new RoleDefinition('platform.admin', 'admin')];

            Event::fake([RoleCreated::class]);

            $exit = self::afterFirstRead(static fn (): int => Artisan::call(SyncPermissionsCommand::NAME), static function (Connection $other): void {
                $other->table('permissions')->insert(['id' => (string) Str::uuid(), 'name' => 'posts:edit']);
                $other->table('roles')->insert(['id' => (string) Str::uuid(), 'name' => 'admin', 'catalogue_key' => 'platform.admin', 'is_system' => true]);
            });

            self::assertSame(0, $exit, Artisan::output());
            self::assertSame(1, DB::table('permissions')->where('name', 'posts:edit')->count());
            self::assertSame(['platform.admin'], DB::table('roles')->pluck('catalogue_key')->all());

            Event::assertNotDispatched(RoleCreated::class);
        });
    }

    /**
     * Run the race outside the test's transaction, so the sync sees what the
     * other session commits; SQLite, which skips it, keeps its transaction.
     *
     * @return list<string|null>
     */
    #[\Override]
    protected function connectionsToTransact(): array
    {
        /** @var list<string|null> $connections */
        $connections = parent::connectionsToTransact();

        return DB::connection()->getDriverName() === 'sqlite' ? $connections : [];
    }
}
