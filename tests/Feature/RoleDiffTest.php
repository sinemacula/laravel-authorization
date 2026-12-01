<?php

declare(strict_types = 1);

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Console\Support\RoleChange;
use SineMacula\Laravel\Authorization\Console\Support\RoleDiff;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\TestCase;

/**
 * Feature tests for `RoleDiff`, which lists the declared roles by what the sync
 * does to each. The rows are unsaved models.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @SuppressWarnings("php:S1192")
 */
#[CoversClass(RoleDiff::class)]
final class RoleDiffTest extends TestCase
{
    /**
     * Every role is listed with its action, in the order the actions are
     * listed, with the permissions to grant and revoke, and counted per action.
     *
     * @return void
     */
    public function testListsAndCountsEveryRoleByAction(): void
    {
        $add       = new RoleChange(new RoleDefinition('a', 'admin', ['posts:edit'], 'web', 1, 'Administers'), null, [new PermissionDefinition('posts:edit')], []);
        $update    = new RoleChange(new RoleDefinition('b', 'editor'), new Role(['name' => 'editor']), [], [new Permission(['name' => 'posts:purge'])]);
        $unchanged = new RoleChange(new RoleDefinition('c', 'viewer'), new Role(['name' => 'viewer']), [], []);
        $row       = (new Role)->forceFill(['id' => 'd', 'name' => 'owner', 'guard' => 'api', 'rank' => 0, 'description' => 'Owns']);
        $diff      = new RoleDiff([$add], [$update], [$row], [$unchanged]);

        self::assertSame([
            ['action' => 'add', 'id' => 'a', 'name' => 'admin', 'guard' => 'web', 'rank' => 1, 'description' => 'Administers', 'grant' => ['posts:edit'], 'revoke' => []],
            ['action' => 'update', 'id' => 'b', 'name' => 'editor', 'guard' => null, 'rank' => null, 'description' => null, 'grant' => [], 'revoke' => ['posts:purge']],
            ['action' => 'undeclared', 'id' => 'd', 'name' => 'owner', 'guard' => 'api', 'rank' => 0, 'description' => 'Owns', 'grant' => [], 'revoke' => []],
            ['action' => 'unchanged', 'id' => 'c', 'name' => 'viewer', 'guard' => null, 'rank' => null, 'description' => null, 'grant' => [], 'revoke' => []],
        ], $diff->entries());

        self::assertSame(['add' => 1, 'update' => 1, 'undeclared' => 1, 'unchanged' => 1], $diff->summary());
    }

    /**
     * An empty diff lists nothing and counts every action as none.
     *
     * @return void
     */
    public function testAnEmptyDiffCountsNothing(): void
    {
        $diff = new RoleDiff;

        self::assertSame([], $diff->entries());
        self::assertSame(['add' => 0, 'update' => 0, 'undeclared' => 0, 'unchanged' => 0], $diff->summary());
    }
}
