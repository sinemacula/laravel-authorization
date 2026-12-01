<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

use SineMacula\Laravel\Authorization\Enums\GrantPlacement;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason;

/**
 * Thrown when a role would be granted, or activated, where its declaration does
 * not allow it, or to a grantee it does not allow. The reason is the one a
 * delegated decision refuses the same grant with.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class RoleGrantLimitException extends \InvalidArgumentException
{
    /**
     * Create a new exception instance.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason  $reason
     * @param  string  $role
     * @param  \SineMacula\Laravel\Authorization\Enums\GrantPlacement|null  $placement
     */
    public function __construct(

        /** `administration.placement` or `administration.grantee`. */
        private readonly DecisionReason $reason,

        /** The role's name. */
        private readonly string $role,

        // Where the role may be granted, which the message names.
        ?GrantPlacement $placement = null,
    ) {
        $where = match ($placement) {
            GrantPlacement::PLATFORM    => 'platform-wide',
            GrantPlacement::TENANT      => 'in a tenant',
            GrantPlacement::ROOT_TENANT => 'in a tenant at the top of the tree',
            default                     => 'there',
        };

        parent::__construct($reason === DecisionReason::ADMINISTRATION_GRANTEE
            ? "Role '{$role}' cannot be granted to a machine, or a grantee whose kind is unknown."
            : "Role '{$role}' can only be granted {$where}.");
    }

    /**
     * Return the reason the grant is refused.
     *
     * @return \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReason
     */
    public function getReason(): DecisionReason
    {
        return $this->reason;
    }

    /**
     * Return the role's name.
     *
     * @return string
     */
    public function getRole(): string
    {
        return $this->role;
    }
}
