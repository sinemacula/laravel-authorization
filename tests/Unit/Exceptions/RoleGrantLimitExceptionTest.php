<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;
use SineMacula\Laravel\Authorization\Exceptions\RoleGrantLimitException;

/**
 * Unit tests for `RoleGrantLimitException`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleGrantLimitException::class)]
final class RoleGrantLimitExceptionTest extends TestCase
{
    /**
     * The message names the role and where it may be granted, or the grantees
     * it refuses, and the exception carries the reason and the role.
     *
     * @return void
     */
    public function testNamesTheRoleAndItsLimit(): void
    {
        $message = static fn (DecisionReason $reason, ?GrantPlacement $placement): string => (new RoleGrantLimitException($reason, 'owner', $placement))->getMessage();
        $placed  = DecisionReason::ADMINISTRATION_PLACEMENT;

        self::assertSame('Role \'owner\' can only be granted platform-wide.', $message($placed, GrantPlacement::PLATFORM));
        self::assertSame('Role \'owner\' can only be granted in a tenant.', $message($placed, GrantPlacement::TENANT));
        self::assertSame('Role \'owner\' can only be granted in a tenant at the top of the tree.', $message($placed, GrantPlacement::ROOT_TENANT));
        self::assertSame('Role \'owner\' can only be granted there.', $message($placed, null));
        $machine = $message(DecisionReason::ADMINISTRATION_GRANTEE, GrantPlacement::TENANT);

        self::assertSame('Role \'owner\' cannot be granted to a machine, or a grantee whose kind is unknown.', $machine);

        $exception = new RoleGrantLimitException(DecisionReason::ADMINISTRATION_GRANTEE, 'owner');

        self::assertSame([DecisionReason::ADMINISTRATION_GRANTEE, 'owner'], [$exception->getReason(), $exception->getRole()]);
        self::assertInstanceOf(\InvalidArgumentException::class, $exception);
    }
}
