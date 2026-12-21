<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Evaluation;

use SineMacula\Laravel\Authorization\Config\MandatoryRequirementsConfigValidator;

/**
 * The authentication requirement each action must meet, however the check is
 * allowed (`authorization.mandatory_requirements`).
 *
 * An action takes the requirement of the entry naming it exactly or, failing
 * that, of the first pattern that matches it, with `fnmatch` and `FNM_NOESCAPE`
 * as statements match actions. Entries never combine: the one found is the
 * action's whole requirement, and one mapped to null exempts it. The map is
 * validated at boot and again here, and each action is looked up once per
 * request or job.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class MandatoryRequirements
{
    /** @var array<string, \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null> The requirement of each action looked up. */
    private array $found = [];

    /** @var array<string, \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null> The requirement of each action named exactly. */
    private readonly array $exact;

    /** @var array<string, \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null> The requirement of each pattern, in the order given. */
    private readonly array $patterns;

    /**
     * Create a new map of mandatory requirements.
     *
     * @param  array<string, \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null>  $entries
     */
    private function __construct(

        /** The requirement of each action name or pattern, in the order given. */
        private readonly array $entries,
    ) {
        $exact    = [];
        $patterns = [];

        foreach ($entries as $entry => $requirement) {
            if (self::isPattern($entry)) {
                $patterns[$entry] = $requirement;
            } else {
                $exact[$entry] = $requirement;
            }
        }

        $this->exact    = $exact;
        $this->patterns = $patterns;
    }

    /**
     * Build the map from its configuration, refusing any other shape.
     *
     * @param  mixed  $value
     * @return self
     *
     * @throws \SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException
     */
    public static function fromConfig(mixed $value): self
    {
        return new self(MandatoryRequirementsConfigValidator::requirements($value));
    }

    /**
     * Return the requirement every check of the action must meet, or null when
     * it has none.
     *
     * @param  string  $action
     * @return \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null
     */
    public function for(string $action): ?AuthenticationRequirement
    {
        if (\array_key_exists($action, $this->found)) {
            return $this->found[$action];
        }

        return $this->found[$action] = $this->lookUp($action);
    }

    /**
     * Describe each entry, in the order given: its action name or pattern, its
     * requirement (null exempting the actions it names), and the earlier
     * pattern that matches every action a pattern names, when that can be
     * shown, so the entry never applies.
     *
     * @return list<array{action: string, requirement: array<string, array{max_age: int|null, min?: string}>|null, shadowed_by: string|null}>
     */
    public function describe(): array
    {
        $described = [];
        $earlier   = [];

        foreach ($this->entries as $entry => $requirement) {
            $isPattern   = self::isPattern($entry);
            $described[] = ['action' => $entry, 'requirement' => $requirement?->toArray(), 'shadowed_by' => $isPattern ? self::coveringOf($earlier, $entry) : null];

            if (!$isPattern) {
                continue;
            }

            $earlier[] = $entry;
        }

        return $described;
    }

    /**
     * Return the requirement of the entry that names the action.
     *
     * @param  string  $action
     * @return \SineMacula\Laravel\Authorization\Evaluation\AuthenticationRequirement|null
     */
    private function lookUp(string $action): ?AuthenticationRequirement
    {
        if (\array_key_exists($action, $this->exact)) {
            return $this->exact[$action];
        }

        $pattern = self::firstMatching(\array_keys($this->patterns), $action);

        return $pattern === null ? null : $this->patterns[$pattern];
    }

    /**
     * Return the first of the patterns that matches the name, as statements
     * match actions, or null when none does.
     *
     * @param  list<string>  $patterns
     * @param  string  $name
     * @return string|null
     */
    private static function firstMatching(array $patterns, string $name): ?string
    {
        foreach ($patterns as $pattern) {
            if (\fnmatch($pattern, $name, \FNM_NOESCAPE)) {
                return $pattern;
            }
        }

        return null;
    }

    /**
     * Return the first of the earlier patterns shown to match every action the
     * pattern names: one ending in `*` and holding no other wildcard, whose
     * text before the `*` begins the pattern's text before its first wildcard.
     *
     * @param  list<string>  $earlier
     * @param  string  $pattern
     * @return string|null
     */
    private static function coveringOf(array $earlier, string $pattern): ?string
    {
        $literal = \substr($pattern, 0, \strcspn($pattern, '*?['));

        foreach ($earlier as $candidate) {
            $prefix = \substr($candidate, 0, -1);

            if (\str_ends_with($candidate, '*') && !self::isPattern($prefix) && \str_starts_with($literal, $prefix)) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * Determine whether an entry is a pattern rather than an action's name.
     *
     * @param  string  $entry
     * @return bool
     */
    private static function isPattern(string $entry): bool
    {
        return \strpbrk($entry, '*?[') !== false;
    }
}
