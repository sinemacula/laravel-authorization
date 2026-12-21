<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Evaluation;

use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage;
use SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome;

/**
 * One step of a decision: the stage it belongs to, what it found, the statement
 * it assessed (none for a permission, a session cap, or a cap stage that found
 * nothing to cap by), the guardrail, permission boundary, session cap or
 * administration constraint it is about when it is about no one statement, the
 * held permission that allowed the check when the step is the permission's and
 * found one, and the condition keys it tested with whether each held, and the
 * `${…}` references the statement it assessed names, by key.
 *
 * A step of an explained check also carries each condition test on its own,
 * with what it found (see `ConditionResult`), and the `${…}` references of the
 * statement's resource patterns that could not be resolved, by key. An everyday
 * check's steps carry neither.
 *
 * Never a value: only key names and results reach the trace.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class TraceEntry
{
    /**
     * Create a new trace entry.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionStage  $stage
     * @param  \SineMacula\Laravel\Authorization\Evaluation\Enums\TraceOutcome  $outcome
     * @param  \SineMacula\Laravel\Authorization\Evaluation\StatementReference|null  $statement
     * @param  array<string, bool>  $conditions
     * @param  string|null  $cap
     * @param  string|null  $permission
     * @param  list<string>  $dependencies
     * @param  list<\SineMacula\Laravel\Authorization\Evaluation\ConditionResult>|null  $tests
     * @param  list<string>  $unresolved
     */
    public function __construct(

        /** The stage the step belongs to. */
        public DecisionStage $stage,

        /** What the step found. */
        public TraceOutcome $outcome,

        /** The statement assessed; null for a permission, or a cap stage that capped nothing. */
        public ?StatementReference $statement = null,

        /** Each condition key tested, with whether it held. */
        public array $conditions = [],

        /** The guardrail or permission boundary a step about no one statement is about, as `name[key]`, the session cap, by its name (see `SessionCaps`), such as one that refused the check, or the administration constraint that refused it, by its reason code; null for none. */
        public ?string $cap = null,

        /** The held permission, as it was granted (a pattern such as `posts:*` included), that allowed the check at the permission step; null for any other step. */
        public ?string $permission = null,

        /** The path of each `${…}` reference the statement assessed names in its condition operands and resource patterns. */
        public array $dependencies = [],

        /** Each condition test the statement made, with what it found, for a step of an explained check; null for any other. */
        public ?array $tests = null,

        /** The key of each `${…}` reference of the statement's resource patterns that could not be resolved, for a step of an explained check. */
        public array $unresolved = [],
    ) {}

    /**
     * Return the entry as one line of an explanation: the statement it
     * assessed, else the guardrail, boundary or session cap it is about, else
     * the held permission that allowed the check, else what its stage weighs,
     * the permission at the allow stage and the caps at a cap stage.
     *
     * @return string
     */
    public function toString(): string
    {
        $conditions = [];

        foreach ($this->conditions as $key => $holds) {
            $conditions[] = $key . ($holds ? ' held' : ' failed');
        }

        return "[{$this->stage->value}] {$this->subject()}: {$this->outcome->value}" . ($conditions === [] ? '' : ' (' . \implode(', ', $conditions) . ')');
    }

    /**
     * Return what the entry is about, as its explanation names it: the
     * statement it assessed, else the guardrail, boundary or session cap, else
     * the held permission that allowed the check, else what its stage weighs.
     *
     * @return string
     */
    private function subject(): string
    {
        $held = $this->permission === null ? null : 'permission "' . $this->permission . '"';

        return $this->statement?->toString() ?? $this->cap ?? $held ?? $this->weighed();
    }

    /**
     * Return what the entry's stage weighs, as its explanation names it.
     *
     * @return string
     */
    private function weighed(): string
    {
        return match ($this->stage) {
            DecisionStage::GUARDRAIL      => 'guardrails',
            DecisionStage::BOUNDARY       => 'boundaries',
            DecisionStage::SESSION        => 'session caps',
            DecisionStage::ADMINISTRATION => 'administration constraints',
            DecisionStage::AUTHENTICATION => 'mandatory authentication requirement',
            default                       => 'permission',
        };
    }
}
