<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Console\Support\RoleChange;
use SineMacula\Laravel\Authorization\Console\Support\RoleLimitConflicts;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Exceptions\InvalidRoleCatalogueException;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\RoleDefinition;
use Tests\Concerns\RecordsRowLocks;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubMachine;
use Tests\TestCase;

/**
 * Feature tests for the refusal of a change to a declared role's grant limits
 * that a live grant of it breaks.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleLimitConflicts::class)]
final class RoleLimitConflictsTest extends TestCase
{
    use RecordsRowLocks;

    /** @var string The id of the declared role. */
    private const string ID = '0f5a2b1e-6c1d-4f7a-9b3e-2d4c5e6f7a8b';

    /**
     * A live grant, or an unexpired activation, the new limits refuse is named
     * in the refusal, five at most; an expired one, one the limits allow and
     * one naming half a tenant are not.
     *
     * @return void
     */
    public function testTheLiveGrantsTheNewLimitsRefuseAreNamed(): void
    {
        $role = self::role();

        self::grant($role, StubGrantee::class, 'kept', null, null);
        self::grant($role, StubGrantee::class, 'expired', 'team', '1', '2000-01-01 00:00:00');
        self::grant($role, StubGrantee::class, 'half', 'team', null);
        self::grant($role, StubMachine::class, 'svc', null, null);

        foreach (['e', 'd', 'c', 'b', 'a'] as $id) {
            self::grant($role, StubGrantee::class, $id, 'team', $id);
        }

        self::activate($role, StubGrantee::class, 'responder');

        $change  = new RoleChange(new RoleDefinition(self::ID, 'admin', placement: GrantPlacement::PLATFORM, grantees: GranteeKind::NON_MACHINE), $role, [], []);
        $grantee = StubGrantee::class;

        try {
            RoleLimitConflicts::assertNone([$change]);

            self::fail('The change was not refused.');
        } catch (InvalidRoleCatalogueException $exception) {
            self::assertSame(
                'Invalid role declared by role ' . self::ID . ': 7 live grants break its new limits ('
                . "{$grantee}:a in team:a, {$grantee}:b in team:b, {$grantee}:c in team:c, {$grantee}:d in team:d, {$grantee}:e in team:e, ...); "
                . 'revoke them first.',
                $exception->getMessage(),
            );
        }
    }

    /**
     * A refusal naming every breaking grant and activation ends with them, in
     * order.
     *
     * @return void
     */
    public function testARefusalOfFiveNamesThemAllInOrder(): void
    {
        $role = self::role();

        foreach (['e', 'd', 'c', 'b'] as $id) {
            self::grant($role, 'user', $id, 'team', $id);
        }

        self::activate($role, 'user', 'a');

        $this->expectExceptionMessage('5 live grants break its new limits (user:a in team:a, user:b in team:b, user:c in team:c, user:d in team:d, user:e in team:e); revoke');

        RoleLimitConflicts::assertNone([new RoleChange(new RoleDefinition(self::ID, 'admin', placement: GrantPlacement::PLATFORM), $role, [], [])]);
    }

    /**
     * A role with no row, or whose limits do not change, reads no grant; one
     * whose grants all keep to its new limits passes, its grants read under a
     * lock.
     *
     * @return void
     */
    public function testOnlyAChangeOfLimitsReadsTheGrantsUnderALock(): void
    {
        $role = self::role();

        self::grant($role, StubGrantee::class, 'kept', null, null);

        $definition = new RoleDefinition(self::ID, 'admin', placement: GrantPlacement::PLATFORM);
        $assert     = static fn (RoleChange ...$changes): \Closure => static function () use ($changes): void {
            RoleLimitConflicts::assertNone(\array_values($changes));
        };

        self::assertSame([], $this->lockedTables($assert(new RoleChange($definition, null, [], []), new RoleChange(new RoleDefinition(self::ID, 'admin'), $role, [], []))));
        self::assertSame(['authorizable_roles', 'break_glass_activations'], $this->lockedTables($assert(new RoleChange($definition, $role, [], []))));
    }

    /**
     * Activate the role for the grantee in the tenant of its key, unexpired.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  string  $type
     * @param  string  $id
     * @return void
     */
    private static function activate(Role $role, string $type, string $id): void
    {
        DB::table('break_glass_activations')->insert([
            'id'                => (string) Str::uuid(),
            'role_id'           => $role->id,
            'authorizable_type' => $type,
            'authorizable_id'   => $id,
            'tenant_type'       => 'team',
            'tenant_id'         => $id,
            'justification'     => 'incident',
            'activated_at'      => '2000-01-01 00:00:00',
            'expires_at'        => '2999-01-01 00:00:00',
        ]);
    }

    /**
     * Store the declared role as a platform system role.
     *
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    private static function role(): Role
    {
        return Role::query()->forceCreate(['id' => self::ID, 'name' => 'admin', 'is_system' => true]);
    }

    /**
     * Grant the role to the grantee in the tenant columns given, until the
     * expiry or forever.
     *
     * @param  \SineMacula\Laravel\Authorization\Models\Role  $role
     * @param  string  $type
     * @param  string  $id
     * @param  string|null  $tenantType
     * @param  string|null  $tenantId
     * @param  string|null  $expiresAt
     * @return void
     */
    private static function grant(Role $role, string $type, string $id, ?string $tenantType, ?string $tenantId, ?string $expiresAt = null): void
    {
        DB::table('authorizable_roles')->insert([
            'role_id'           => $role->id,
            'authorizable_type' => $type,
            'authorizable_id'   => $id,
            'tenant_type'       => $tenantType,
            'tenant_id'         => $tenantId,
            'expires_at'        => $expiresAt,
        ]);
    }
}
