<?php

declare(strict_types = 1);

namespace Tests\Feature\Support;

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Exceptions\RoleGrantLimitException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\GrantLimits;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\RecordsRowLocks;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Feature\Stubs\StubMachine;
use Tests\Feature\Stubs\StubTenantTree;
use Tests\TestCase;

/**
 * Feature tests for the limits a declared role puts on where it is granted and
 * to whom.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(GrantLimits::class)]
final class GrantLimitsTest extends TestCase
{
    use RecordsRowLocks;

    /**
     * Clear the morph map a test set.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        Relation::morphMap([], false);

        parent::tearDown();
    }

    /**
     * Each placement allows a grant only in the tenants it names: none for the
     * platform, any for a tenant, one with no ancestors for a root tenant.
     *
     * @return void
     */
    public function testAPlacementAllowsOnlyTheTenantsItNames(): void
    {
        $root  = new Reference('stub_tenant', 'root');
        $child = new Reference('stub_tenant', 'child');
        $user  = new Reference(StubGrantee::class, 'user-1');

        $this->app?->instance(TenantTree::class, (new StubTenantTree)->put($root, null)->put($child, $root));

        $refusals = static fn (?GrantPlacement $placement): array => \array_map(
            static fn (?Reference $tenant): ?DecisionReason => GrantLimits::refusal($placement, null, $user, $tenant),
            [null, $root, $child],
        );

        $refused = DecisionReason::ADMINISTRATION_PLACEMENT;

        self::assertSame([null, null, null], $refusals(null));
        self::assertSame([null, null, null], $refusals(GrantPlacement::ANY));
        self::assertSame([null, $refused, $refused], $refusals(GrantPlacement::PLATFORM));
        self::assertSame([$refused, null, null], $refusals(GrantPlacement::TENANT));
        self::assertSame([$refused, null, $refused], $refusals(GrantPlacement::ROOT_TENANT));
    }

    /**
     * A role for grantees that are no machine refuses a machine, and a type
     * whose kind cannot be told, through the morph map or not.
     *
     * @return void
     */
    public function testAGranteeLimitRefusesAMachineAndAnUnknownKind(): void
    {
        Relation::morphMap(['limits_machine' => StubMachine::class, 'limits_user' => StubGrantee::class]);

        $refusal = static fn (?GranteeKind $kind, string $type): ?DecisionReason => GrantLimits::refusal(null, $kind, new Reference($type, '1'), null);

        self::assertNull($refusal(GranteeKind::NON_MACHINE, StubGrantee::class));
        self::assertNull($refusal(GranteeKind::NON_MACHINE, 'limits_user'));
        self::assertSame(DecisionReason::ADMINISTRATION_GRANTEE, $refusal(GranteeKind::NON_MACHINE, StubMachine::class));
        self::assertSame(DecisionReason::ADMINISTRATION_GRANTEE, $refusal(GranteeKind::NON_MACHINE, 'limits_machine'));
        self::assertSame(DecisionReason::ADMINISTRATION_GRANTEE, $refusal(GranteeKind::NON_MACHINE, 'unknown_type'));
        self::assertNull($refusal(GranteeKind::ANY, StubMachine::class));
        self::assertNull($refusal(null, 'unknown_type'));
    }

    /**
     * A role's own limits are read off the role.
     *
     * @return void
     */
    public function testARolesOwnLimitsAreReadOffIt(): void
    {
        $role    = (new Role)->forceFill(['name' => 'owner', 'placement' => GrantPlacement::TENANT, 'grantees' => GranteeKind::NON_MACHINE]);
        $machine = new Reference(StubMachine::class, '1');

        self::assertSame(DecisionReason::ADMINISTRATION_PLACEMENT, GrantLimits::refusalOf($role, $machine, null));
        self::assertSame(DecisionReason::ADMINISTRATION_GRANTEE, GrantLimits::refusalOf($role, $machine, new Reference('stub_tenant', 'a')));
    }

    /**
     * The limits a grant is held to are the role's as stored, read in one query
     * under a shared lock, never the model's in hand, and a grant of anything
     * else is passed over.
     *
     * @return void
     */
    public function testTheStoredLimitsAreAssertedNeverTheModelsInHand(): void
    {
        $user       = new Reference(StubGrantee::class, 'user-1');
        $tenant     = new GrantScope(new Reference('stub_tenant', 'a'));
        $free       = Role::query()->create(['name' => 'free']);
        $limited    = Role::query()->create(['name' => 'limited']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);

        $limited->forceFill(['placement' => GrantPlacement::PLATFORM])->save();
        $limited->placement = GrantPlacement::ANY;

        DB::enableQueryLog();

        GrantLimits::assert($user, []);
        GrantLimits::assert($user, [[$permission, $tenant]]);
        GrantLimits::assert($user, [[$free, $tenant], [$limited, GrantScope::platform()]]);

        self::assertCount(1, DB::getQueryLog());

        self::assertSame(['roles'], $this->lockedTables(static fn () => GrantLimits::assert($user, [[$free, $tenant]])));

        try {
            GrantLimits::assert($user, [[$free, $tenant], [$limited, $tenant]]);

            self::fail('The grant was not refused.');
        } catch (RoleGrantLimitException $exception) {
            self::assertSame(DecisionReason::ADMINISTRATION_PLACEMENT, $exception->getReason());
            self::assertSame('limited', $exception->getRole());
            self::assertSame('Role \'limited\' can only be granted platform-wide.', $exception->getMessage());
        }
    }
}
