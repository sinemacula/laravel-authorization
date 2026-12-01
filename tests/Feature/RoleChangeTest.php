<?php

declare(strict_types = 1);

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Console\Support\RoleChange;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\PermissionDefinition;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\TestCase;

/**
 * Feature tests for `RoleChange`, one declared role and what the sync changes
 * for it. The rows are unsaved models.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleChange::class)]
final class RoleChangeTest extends TestCase
{
    /** @var string The role's id. */
    private const string ID = '0f5a2b1e-6c1d-4f7a-9b3e-2d4c5e6f7a8b';

    /**
     * Return a row of each kind, with whether it differs.
     *
     * @return iterable<string, array{\SineMacula\Laravel\Authorization\Models\Role|null, bool}>
     */
    public static function rows(): iterable
    {
        $row = static fn (array $columns): Role => new Role(['name' => 'admin', 'rank' => 1, 'description' => 'Administers', ...$columns]);

        yield 'no row' => [null, true];
        yield 'a matching row' => [$row([]), false];
        yield 'another name' => [$row(['name' => 'administrator']), true];
        yield 'another rank' => [$row(['rank' => 2]), true];
        yield 'no rank' => [$row(['rank' => null]), true];
        yield 'another description' => [$row(['description' => null]), true];
    }

    /**
     * A declaration with no row, or whose row's name, rank or description
     * differs, changes the role.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role|null  $row
     * @param  bool  $changes
     * @return void
     */
    #[DataProvider('rows')]
    public function testTheRoleChangesWhenItsColumnsDiffer(?Role $row, bool $changes): void
    {
        $change = new RoleChange(new RoleDefinition(self::ID, 'admin', rank: 1, description: 'Administers'), $row, [], []);

        self::assertSame($changes, $change->changesRole());
        self::assertSame($changes, $change->isChanged());
    }

    /**
     * A matching row is still changed when a permission is to be granted or
     * revoked.
     *
     * @return void
     */
    public function testAPermissionToGrantOrRevokeIsAChange(): void
    {
        $definition = new RoleDefinition(self::ID, 'admin');
        $row        = new Role(['name' => 'admin']);

        self::assertTrue((new RoleChange($definition, $row, [new PermissionDefinition('posts:edit')], []))->isChanged());
        self::assertTrue((new RoleChange($definition, $row, [], [new Permission(['name' => 'posts:edit'])]))->isChanged());
        self::assertFalse((new RoleChange($definition, $row, [], []))->isChanged());
    }

    /**
     * A row's limits differ from the declared ones only when either differs, no
     * limit stored counting as any; a role with no row changes no limits.
     *
     * @return void
     */
    public function testTheLimitsChangeWhenEitherDiffers(): void
    {
        $limited = new RoleDefinition(self::ID, 'admin', placement: GrantPlacement::ROOT_TENANT, grantees: GranteeKind::NON_MACHINE);
        $free    = new RoleDefinition(self::ID, 'admin');
        $row     = static fn (?GrantPlacement $placement, ?GranteeKind $limit): Role => (new Role)->forceFill(['name' => 'admin', 'placement' => $placement, 'grantees' => $limit]);

        self::assertFalse((new RoleChange($free, $row(null, null), [], []))->changesLimits());
        self::assertFalse((new RoleChange($free, $row(GrantPlacement::ANY, GranteeKind::ANY), [], []))->isChanged());
        self::assertFalse((new RoleChange($limited, $row(GrantPlacement::ROOT_TENANT, GranteeKind::NON_MACHINE), [], []))->changesLimits());
        self::assertTrue((new RoleChange($limited, $row(GrantPlacement::ROOT_TENANT, null), [], []))->changesLimits());
        self::assertTrue((new RoleChange($limited, $row(null, GranteeKind::NON_MACHINE), [], []))->isChanged());
        self::assertFalse((new RoleChange($limited, null, [], []))->changesLimits());
    }
}
