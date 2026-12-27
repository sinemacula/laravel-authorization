<?php

declare(strict_types = 1);

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Console\Support\RoleChange;
use SineMacula\Laravel\Authorization\Console\Support\RoleDiff;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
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
        $owns = ['name' => 'owner', 'guard' => 'api', 'rank' => 0, 'description' => 'Owns', 'placement' => GrantPlacement::PLATFORM];
        $row  = (new Role)->forceFill(['id' => '4', 'catalogue_key' => 'd', ...$owns]);

        $admin     = new RoleDefinition('a', 'admin', ['posts:edit'], 'web', 1, 'Administers', GrantPlacement::ROOT_TENANT, GranteeKind::NON_MACHINE);
        $add       = new RoleChange($admin, null, [new PermissionDefinition('posts:edit')], []);
        $update    = new RoleChange(new RoleDefinition('b', 'editor'), (new Role)->forceFill(['id' => '2', 'name' => 'editor']), [], [new Permission(['name' => 'posts:purge'])]);
        $unchanged = new RoleChange(new RoleDefinition('c', 'viewer'), (new Role)->forceFill(['id' => '3', 'name' => 'viewer']), [], []);
        $diff      = new RoleDiff([$add], [$update], [$row], [$unchanged]);
        $defaults  = [
            'action'      => '',
            'key'         => null,
            'id'          => null,
            'name'        => '',
            'guard'       => null,
            'rank'        => null,
            'description' => null,
            'placement'   => 'any',
            'grantees'    => 'any',
            'grant'       => [],
            'revoke'      => [],
        ];
        $entry = static fn (array $values): array => \array_replace($defaults, $values);

        self::assertSame([
            $entry([
                'action'      => 'add',
                'key'         => 'a',
                'name'        => 'admin',
                'guard'       => 'web',
                'rank'        => 1,
                'description' => 'Administers',
                'placement'   => 'root_tenant',
                'grantees'    => 'non_machine',
                'grant'       => ['posts:edit'],
            ]),
            $entry(['action' => 'update', 'key' => 'b', 'id' => '2', 'name' => 'editor', 'revoke' => ['posts:purge']]),
            $entry(['action' => 'undeclared', 'key' => 'd', 'id' => '4', 'name' => 'owner', 'guard' => 'api', 'rank' => 0, 'description' => 'Owns', 'placement' => 'platform']),
            $entry(['action' => 'unchanged', 'key' => 'c', 'id' => '3', 'name' => 'viewer']),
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
