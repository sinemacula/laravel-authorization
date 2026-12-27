<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * One live grant a call takes away, or narrows when `kept` says what stays of
 * it, as a removal hook sees it.
 *
 * It is an immutable value of references, the target's key and immutable
 * instants in UTC, like `ProposedGrant`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class RemovedGrant
{
    /**
     * Create a new removed grant.
     *
     * @param  string  $action
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantedTarget  $target
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  string|null  $application
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantTerms  $held
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantTerms|null  $kept
     */
    public function __construct(

        /** The action the change falls under, such as `authorization:role.revoke`. */
        public string $action,

        /** The role, permission or policy granted. */
        public GrantedTarget $target,

        /** The tenant the grant holds in, or null for platform-wide. */
        public ?Reference $tenant,

        /** The application the grant holds in, or null for every application. */
        public ?string $application,

        /** The grant's reach and expiry as held. */
        public GrantTerms $held,

        /** The reach and expiry the grant keeps, or null when it is taken away. */
        public ?GrantTerms $kept = null,
    ) {}

    /**
     * Return the change of the live grant of the target, held with the reach
     * and expiry given, to the terms kept, or its removal.
     *
     * @param  string  $action
     * @param  \Illuminate\Database\Eloquent\Model  $target
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $tenant
     * @param  string|null  $application
     * @param  array{\DateTimeInterface|null, bool}  $held
     * @param  array{\DateTimeInterface|null, bool}|null  $kept
     * @return self
     *
     * @internal
     */
    public static function of(string $action, Model $target, ?Reference $tenant, ?string $application, array $held, ?array $kept = null): self
    {
        $terms = static fn (array $terms): GrantTerms => new GrantTerms($terms[1], $terms[0] === null ? null : CarbonImmutable::instance($terms[0])->utc());

        return new self($action, GrantedTarget::of($target), $tenant, $application, $terms($held), $kept === null ? null : $terms($kept));
    }

    /**
     * Determine whether the grant is taken away, rather than narrowed.
     *
     * @return bool
     */
    public function isRemoved(): bool
    {
        return $this->kept === null;
    }

    /**
     * Return the key the change is told apart by: everything it says, so a
     * grant held otherwise by the time the call writes has another key.
     *
     * @return string
     */
    public function key(): string
    {
        return \serialize([
            $this->action,
            $this->target->type,
            $this->target->id,
            $this->tenant?->type,
            $this->tenant?->id,
            $this->application,
            $this->held->includeSubtree,
            $this->held->expiresAt?->getTimestamp(),
            $this->kept?->includeSubtree,
            $this->kept?->expiresAt?->getTimestamp(),
        ]);
    }
}
