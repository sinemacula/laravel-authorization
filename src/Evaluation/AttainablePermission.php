<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Evaluation;

/**
 * An action a subject may take in a scope, now or once it authenticates again,
 * as `attainablePermissionsFor()` lists it.
 *
 * Its requirements are those of its `insufficient_authentication` decision, for
 * a UI to choose its prompt by, and none for an action allowed now. They do not
 * say whether any one or all of them are needed, nor promise an allow once met:
 * the action is decided again when it is taken.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class AttainablePermission
{
    /**
     * Create a new attainable permission.
     *
     * @param  string  $action
     * @param  list<\SineMacula\Laravel\Authorization\Evaluation\UnmetRequirement>  $requirements
     */
    public function __construct(

        /** The action. */
        public string $action,

        /** Each unmet requirement its decision named; none when the action is allowed now. */
        public array $requirements = [],
    ) {}

    /**
     * Determine whether the action is allowed now, with the authentication the
     * session already has.
     *
     * @return bool
     */
    public function isAllowed(): bool
    {
        return $this->requirements === [];
    }

    /**
     * Return the action, whether it is allowed now and its unmet requirements.
     *
     * @return array{action: string, allowed: bool, requirements: list<array<string, mixed>>}
     */
    public function toArray(): array
    {
        return [
            'action'       => $this->action,
            'allowed'      => $this->isAllowed(),
            'requirements' => \array_map(static fn (UnmetRequirement $unmet): array => $unmet->toArray(), $this->requirements),
        ];
    }
}
