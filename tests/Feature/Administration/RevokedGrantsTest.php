<?php

declare(strict_types = 1);

namespace Tests\Feature\Administration;

use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\RevokedGrants;
use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\TestCase;

/**
 * Feature tests for `RevokedGrants`, the role grants a sync revokes.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RevokedGrants::class)]
final class RevokedGrantsTest extends TestCase
{
    /**
     * A stored grant is one of those revoked only when its grantee, role,
     * tenant and application are all the same, byte for byte, whatever either
     * reach.
     *
     * @return void
     */
    public function testOnlyTheExactGrantsAreIncluded(): void
    {
        $user    = new Reference('user', '1');
        $tenant  = new Reference('tenant', 'a');
        $revoked = new RevokedGrants($user, new GrantScope($tenant, 'billing'), ['5' => false, 'role-1' => true]);

        self::assertTrue($revoked->includes($user, '5', new GrantScope($tenant, 'billing')));
        self::assertTrue($revoked->includes($user, 'role-1', new GrantScope($tenant, 'billing', false)));
        self::assertFalse($revoked->includes($user, '05', new GrantScope($tenant, 'billing')));
        self::assertFalse($revoked->includes(new Reference('user', '01'), '5', new GrantScope($tenant, 'billing')));
        self::assertFalse($revoked->includes(new Reference('team', '1'), '5', new GrantScope($tenant, 'billing')));
        self::assertFalse($revoked->includes($user, '5', new GrantScope(null, 'billing')));
        self::assertFalse($revoked->includes($user, '5', new GrantScope(new Reference('tenant', 'A'), 'billing')));
        self::assertFalse($revoked->includes($user, '5', new GrantScope(new Reference('other', 'a'), 'billing')));
        self::assertFalse($revoked->includes($user, '5', new GrantScope($tenant)));

        $platform = new RevokedGrants($user, GrantScope::platform(), ['5' => true]);

        self::assertTrue($platform->includes($user, '5', GrantScope::platform()));
        self::assertFalse($platform->includes($user, '5', new GrantScope($tenant)));
    }
}
