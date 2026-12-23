<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Exceptions;

use SineMacula\Laravel\Authorization\Contracts\BulkTenantTree;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;

/**
 * Thrown when a query needs the ancestors of many tenants at once and the bound
 * tenant tree does not implement `BulkTenantTree`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final class UnsupportedTenantTreeException extends \LogicException
{
    /**
     * Create a new exception instance.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\TenantTree  $tree
     */
    public function __construct(TenantTree $tree)
    {
        parent::__construct(\sprintf('The tenant tree %s must implement %s.', $tree::class, BulkTenantTree::class));
    }
}
