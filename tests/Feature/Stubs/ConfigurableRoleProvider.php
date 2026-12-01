<?php

declare(strict_types = 1);

namespace Tests\Feature\Stubs;

use SineMacula\Laravel\Authorization\Contracts\RoleProvider;

/**
 * Stub provider returning whatever a test sets, malformed entries included.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class ConfigurableRoleProvider implements RoleProvider
{
    /** @var array<int, mixed> What `roles()` returns. */
    public static array $roles = [];

    /**
     * Return the roles the test set.
     *
     * @return list<\SineMacula\Laravel\Authorization\Support\RoleDefinition>
     */
    #[\Override]
    public function roles(): array
    {
        /** @var list<\SineMacula\Laravel\Authorization\Support\RoleDefinition> */
        return self::$roles;
    }
}
