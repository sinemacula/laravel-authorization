<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use SineMacula\Laravel\Authorization\Support\GrantScope;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The role grants a sync revokes from its grantee in the scope it writes, as
 * stored, for the rank of each role it grants to be weighed on what is left
 * (see `OperationConstraints`). Only a sync builds it, from the rows it holds
 * under lock, and each of those revocations is decided in the same call.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class RevokedGrants
{
    /**
     * Create the record of a sync's revocations.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @param  array<array-key, bool>  $roles
     */
    public function __construct(

        /** The grantee the sync writes for. */
        private Reference $grantee,

        /** The tenant and application the sync writes in. */
        private GrantScope $scope,

        /** The reach of each role revoked, by the role's key as stored. */
        private array $roles,
    ) {}

    /**
     * Determine whether the stored role grant is one of those revoked.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  string  $role
     * @param  \SineMacula\Laravel\Authorization\Support\GrantScope  $scope
     * @return bool
     */
    public function includes(Reference $grantee, string $role, GrantScope $scope): bool
    {
        return isset($this->roles[$role])
            && self::isSame($grantee, $this->grantee)
            && self::isSame($scope->tenant, $this->scope->tenant)
            && $scope->application === $this->scope->application;
    }

    /**
     * Determine whether the two references name the same record, byte for byte,
     * or are both null.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $left
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $right
     * @return bool
     */
    private static function isSame(?Reference $left, ?Reference $right): bool
    {
        return $left?->type === $right?->type && $left?->id === $right?->id;
    }
}
