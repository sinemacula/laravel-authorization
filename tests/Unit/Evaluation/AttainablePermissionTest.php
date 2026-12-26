<?php

declare(strict_types = 1);

namespace Tests\Unit\Evaluation;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Evaluation\AttainablePermission;
use SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement;
use SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement;

/**
 * Unit tests for an action a listing says may be taken now or after
 * authenticating again.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(AttainablePermission::class)]
final class AttainablePermissionTest extends TestCase
{
    /**
     * An action with no unmet requirement is allowed now.
     *
     * @return void
     */
    public function testAnActionWithNoUnmetRequirementIsAllowed(): void
    {
        $permission = new AttainablePermission('posts:create');

        self::assertTrue($permission->isAllowed());
        self::assertSame(['action' => 'posts:create', 'allowed' => true, 'requirements' => []], $permission->toArray());
    }

    /**
     * An action with an unmet requirement is not allowed now, and names it.
     *
     * @return void
     */
    public function testAnActionWithAnUnmetRequirementIsNotAllowed(): void
    {
        $unmet      = new UnmetRequirement(new AuthenticationRequirement(['multifactor' => 900]), ['multifactor'], 'posts:delete');
        $permission = new AttainablePermission('posts:delete', [$unmet]);

        self::assertFalse($permission->isAllowed());
        self::assertSame([$unmet], $permission->requirements);
        self::assertSame(['action' => 'posts:delete', 'allowed' => false, 'requirements' => [$unmet->toArray()]], $permission->toArray());
    }
}
