<?php

declare(strict_types = 1);

namespace Tests\Feature\Hooks;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Hooks\GrantedTarget;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use Tests\Concerns\StoresDeclaredRoles;
use Tests\TestCase;

/**
 * Feature tests for `GrantedTarget`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(GrantedTarget::class)]
final class GrantedTargetTest extends TestCase
{
    use StoresDeclaredRoles;

    /**
     * A declared role is named with its key; any other target has none.
     *
     * @return void
     */
    public function testOnlyADeclaredRoleHasAKey(): void
    {
        $declared   = self::declaredRole('platform.admin', 'admin');
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);

        self::assertEquals(new GrantedTarget($declared->getMorphClass(), $declared->id, 'platform.admin'), GrantedTarget::of($declared));
        self::assertEquals(new GrantedTarget($role->getMorphClass(), $role->id), GrantedTarget::of($role));
        self::assertEquals(new GrantedTarget($permission->getMorphClass(), $permission->id), GrantedTarget::of($permission));
    }
}
