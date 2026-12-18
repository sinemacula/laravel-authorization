<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Contracts;

use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;

/**
 * Grant removal hook contract.
 *
 * Before a grant call takes away or narrows a live grant, the grant service
 * calls the bound hook with what it proposes, inside the call's transaction and
 * before the package takes any lock of its own for the call: a revocation, a
 * sync that drops a grant or narrows its reach, a grant again that shortens a
 * live grant's expiry or narrows its reach, and the revocation of everything a
 * grantee holds, as when it is deleted. An application uses it to keep an
 * invariant of its own, such as a tenant always keeping a holder of a role.
 *
 * The hook has the grant hook's contract (see `GrantHook`): it may only veto,
 * by throwing, and the whole call then rolls back with nothing written and no
 * event dispatched; it may run more than once for one call; it may take the
 * application's own locks on the package's connection, which roll back with the
 * call; and every package mutation service refuses while it runs. Once every
 * decision is made, the package reads the grants again under a row lock and
 * tries the call again, hook included, unless they are exactly the ones the
 * hook was called for.
 *
 * Expired grants, the expiry sweep, the end of a break-glass activation, a
 * grantee that no longer exists, and the grants a deleted role, permission or
 * policy takes with it are not handed to it: see the administration guide.
 *
 * Exactly one hook is bound. The default is `Hooks\GrantRemovalHooks` holding
 * no hook; when `authorization.removal_hooks` lists hooks, they run first, in
 * order, then the bound hook (see `Hooks\ListedGrantRemovalHooks`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface GrantRemovalHook
{
    /**
     * Inspect the grants the call takes away or narrows, and throw to refuse.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantRemoval  $removal
     * @return void
     *
     * @throws \Throwable
     */
    public function beforeRemoval(GrantRemoval $removal): void;
}
