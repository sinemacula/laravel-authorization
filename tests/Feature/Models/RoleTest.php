<?php

declare(strict_types = 1);

namespace Tests\Feature\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\SupportsPolicies;
use SineMacula\Laravel\Authorization\Enums\GranteeKind;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Exceptions\InvalidDisplayNameException;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;

/**
 * Feature tests for the string casts on the shipped `Role` model, and the
 * policies it takes as a grantee.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(Role::class)]
final class RoleTest extends StringCastsTestCase
{
    /**
     * A role takes policies as a grantee, through the policies table with the
     * role as the grantee.
     *
     * @return void
     */
    public function testARoleTakesPolicies(): void
    {
        $role   = Role::create(['name' => 'editor']);
        $policy = Policy::create(['name' => 'editors', 'document' => ['version' => 1, 'statements' => []]]);

        $role->attachPolicy($policy);

        self::assertInstanceOf(SupportsPolicies::class, $role);
        self::assertSame([$policy->id], $role->policies()->pluck('policies.id')->all());
        self::assertSame([$role->getMorphClass()], DB::table('authorizable_policies')->pluck('authorizable_type')->all());
    }

    /**
     * A role's grant limits are read as their enums, null for none.
     *
     * @return void
     */
    public function testARolesGrantLimitsAreReadAsEnums(): void
    {
        $role = Role::query()->create(['name' => 'owner']);

        self::assertSame([null, null], [$role->placement, $role->grantees]);

        DB::table('roles')->where('id', $role->id)->update(['placement' => 'root_tenant', 'grantees' => 'non_machine']);

        $role->refresh();

        self::assertSame([GrantPlacement::ROOT_TENANT, GranteeKind::NON_MACHINE], [$role->placement, $role->grantees]);
    }

    /**
     * A role's display name is stored trimmed however it is written, and an
     * invalid one is refused before it is saved.
     *
     * @return void
     */
    public function testARolesDisplayNameIsStoredTrimmed(): void
    {
        $role = Role::query()->create(['name' => 'shift-lead', 'display_name' => " Chef d'\u{00E9}quipe "]);

        self::assertSame("Chef d'\u{00E9}quipe", $role->display_name);
        self::assertSame("Chef d'\u{00E9}quipe", DB::table('roles')->where('id', $role->id)->value('display_name'));

        $this->expectException(InvalidDisplayNameException::class);

        $role->display_name = "Shift\nLead";
    }

    /**
     * Create an instance of the model under test.
     *
     * @return \Illuminate\Database\Eloquent\Model
     */
    #[\Override]
    protected static function newModel(): Model
    {
        return new Role;
    }

    /**
     * Return the model's fillable string columns.
     *
     * @return list<string>
     */
    #[\Override]
    protected static function stringColumns(): array
    {
        return ['name', 'guard', 'description', 'display_name', 'parent_id', 'tenant_type', 'tenant_id'];
    }
}
