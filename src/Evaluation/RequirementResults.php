<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Evaluation;

use Illuminate\Support\Carbon;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Subject;

/**
 * What the requirement checker found in the current request or job, so each
 * distinct requirement is put to it once per subject state, however many checks
 * read it.
 *
 * A result is told apart by the requirement, every part with its maximum age
 * and minimum level, and by everything about the subject the checker may read.
 * An unmet or undecidable result is kept for the request or job; a met one
 * until the instant it stays met until, or for the request or job when the
 * requirement has no maximum age. A met result for a requirement with a maximum
 * age that gives no instant is never kept. A subject is told apart by its
 * models' keys, not their attributes, and the scope by its tenant and
 * application. Everything is forgotten when the decisions are (see
 * `DecisionMemory`), so a proof recorded, or anything else the checker reads
 * changed, is judged afresh only once they are.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RequirementResults
{
    /** @var int The generation of the decisions the results were found in (see `DecisionMemory`). */
    private int $generation = 0;

    /** @var array<string, \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null> Each result kept, by its key; null when the checker threw. */
    private array $results = [];

    /** @var \WeakMap<object, int> The number each object with no key is told apart by, never reused. */
    private \WeakMap $numbers;

    /** @var int The number the last object with no key was given. */
    private int $numbered = 0;

    /**
     * Create a new, empty set of results.
     */
    public function __construct()
    {
        $this->numbers = new \WeakMap;
    }

    /**
     * Return the result the checker found for the requirement and the subject,
     * asking it through the callback only when no result is kept.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement  $requirement
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @param  \Closure(): ?\SineMacula\Laravel\Authorization\Evaluation\RequirementResult  $ask
     * @return \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null
     */
    public function remember(AuthenticationRequirement $requirement, Subject $subject, \Closure $ask): ?RequirementResult
    {
        $generation = DecisionMemory::current()->generation();

        if ($generation !== $this->generation) {
            $this->generation = $generation;
            $this->results    = [];
        }

        $key = $this->keyOf($requirement, $subject);

        if (\array_key_exists($key, $this->results) && self::isCurrent($this->results[$key])) {
            return $this->results[$key];
        }

        $result = $ask();

        if (self::isKept($requirement, $result)) {
            $this->results[$key] = $result;
        } else {
            unset($this->results[$key]);
        }

        return $result;
    }

    /**
     * Determine whether a result may be kept: any but a met one for a
     * requirement with a maximum age that gives no instant.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement  $requirement
     * @param  \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null  $result
     * @return bool
     */
    private static function isKept(AuthenticationRequirement $requirement, ?RequirementResult $result): bool
    {
        return $result === null || !$result->isMet || $result->metUntil !== null || !$requirement->isAgeLimited();
    }

    /**
     * Determine whether a kept result still stands: a met one only until the
     * instant it stays met until.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\RequirementResult|null  $result
     * @return bool
     */
    private static function isCurrent(?RequirementResult $result): bool
    {
        return $result?->metUntil === null || $result->metUntil > Carbon::now();
    }

    /**
     * Return the key a result is kept by: the requirement, every part with its
     * options, every field of the subject and the scope the check is made in.
     *
     * @param  \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement  $requirement
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @return string
     */
    private function keyOf(AuthenticationRequirement $requirement, Subject $subject): string
    {
        return \serialize([
            $requirement->toArray(),
            $this->referenceOf($subject->subject),
            $this->referenceOf($subject->identity),
            $this->referenceOf($subject->tenant),
            $subject->application,
            $subject->guard,
            $subject->session,
            $subject->scopes?->scopes(),
            $subject->scopes?->isCapped(),
            $subject->platform,
            TenantScope::currentTenant(),
            TenantScope::isBelowTenant(),
            TenantScope::currentApplication(),
        ]);
    }

    /**
     * Return what tells the object apart: a model's class, connection and key,
     * or else a number given to that object alone.
     *
     * @param  object|null  $object
     * @return array{string, string|null, int|string}|string|null
     */
    private function referenceOf(?object $object): array|string|null
    {
        if ($object === null) {
            return null;
        }

        $key = \method_exists($object, 'getKey') ? $object->getKey() : null;

        if ((\is_int($key) || \is_string($key)) && $key !== '') {
            $connection = \method_exists($object, 'getConnectionName') ? $object->getConnectionName() : null;

            return [$object::class, \is_string($connection) ? $connection : null, $key];
        }

        return '#' . ($this->numbers[$object] ??= ++$this->numbered);
    }
}
