<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * What a grant call proposes to take away or narrow, as the removal hook is
 * handed it: the operation and who makes it, the grantee the rows are held by,
 * each live grant taken away or narrowed, and when it was observed.
 *
 * The grantee is handed as it is named, never resolved to an identity, so a
 * grantee no identity resolves for is never kept from losing its grants. The
 * client of the operation is personal data, handed to the hook alone, as for
 * `GrantWidening`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class GrantRemoval
{
    /**
     * Create a new removal.
     *
     * @param  string  $operationId
     * @param  bool  $isTrusted
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $actor
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $actorIdentity
     * @param  \SineMacula\Laravel\Authorization\Support\Reference|null  $impersonator
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>  $changes
     * @param  \DateTimeImmutable  $observedAt
     * @param  string|null  $ip
     * @param  string|null  $userAgent
     */
    public function __construct(

        /** The id of the operation the call runs as, shared by its decisions and events. */
        public string $operationId,

        /** Whether the call is trusted system work, made without an acting context. */
        public bool $isTrusted,

        /** The acting principal, or the reference a trusted command names, or null for none. */
        public ?Reference $actor,

        /** The identity behind the acting principal, or null for none or a trusted call. */
        public ?Reference $actorIdentity,

        /** Who was impersonating the actor, or null when no one was. */
        public ?Reference $impersonator,

        /** The grantee whose grants are taken away or narrowed. */
        public Reference $grantee,

        /** Each live grant the call takes away or narrows. */
        public array $changes,

        /** When the proposal was observed, in UTC. */
        public \DateTimeImmutable $observedAt,

        /** The IP address the operation came from, or null when unknown: personal data. */
        public ?string $ip = null,

        /** The user agent the operation came from, or null when unknown: personal data. */
        public ?string $userAgent = null,
    ) {}

    /**
     * Return the removal the operation proposes for the grantee, observed at
     * the instant given, with the operation's client.
     *
     * @param  \SineMacula\Laravel\Authorization\Support\Operation  $operation
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $grantee
     * @param  list<\SineMacula\Laravel\Authorization\Hooks\RemovedGrant>  $changes
     * @param  \DateTimeImmutable  $observedAt
     * @return self
     *
     * @internal
     */
    public static function of(Operation $operation, Reference $grantee, array $changes, \DateTimeImmutable $observedAt): self
    {
        return new self(
            $operation->id,
            $operation->isTrusted,
            $operation->actor,
            $operation->identity,
            $operation->impersonator,
            $grantee,
            $changes,
            $observedAt,
            $operation->ip,
            $operation->userAgent,
        );
    }
}
