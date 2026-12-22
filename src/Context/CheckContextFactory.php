<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Context;

use SineMacula\Laravel\Authorization\Contracts\AuthenticationContext;
use SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker;
use SineMacula\Laravel\Authorization\Contracts\ContextSource;
use SineMacula\Laravel\Authorization\Contracts\EnvironmentContext;
use SineMacula\Laravel\Authorization\Contracts\RequestContext;
use SineMacula\Laravel\Authorization\Contracts\ScopeInvariant;
use SineMacula\Laravel\Authorization\Evaluation\CheckContext;
use SineMacula\Laravel\Authorization\Evaluation\PrincipalSelectors;
use SineMacula\Laravel\Authorization\Evaluation\RequirementCheck;
use SineMacula\Laravel\Authorization\Evaluation\RequirementResults;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\ResourceReference;

/**
 * Makes the context of each check from its sources.
 *
 * The trusted sources supply `authentication` (and any namespace the
 * authentication context contributes), `request` and `environment`; the check's
 * subject and resource supply `subject` and `resource`, from their built-in
 * keys and the attribute providers (see `AttributeNamespaces`); the
 * application's sources supply their own namespaces; and what the caller passes
 * is held under `input`, never promoted into another namespace, so a caller
 * passing `['request' => ['ip' => …]]` supplies `input.request.ip`, never
 * `request.ip`. Each check's context is new, and builds a namespace only when a
 * statement of the check reads it, at most once.
 *
 * Each context judges the check's authentication requirements with the bound
 * requirement checker, for the check's subject and its session; without a
 * checker every requirement is unmet.
 *
 * A source claiming a namespace that is not a name (letters, digits and `_`),
 * is reserved, or is supplied by another source or the authentication context,
 * is refused on construction.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class CheckContextFactory
{
    /** @var string The namespace that holds what the caller passes. */
    public const string INPUT = 'input';

    /** @var string What a namespace may be: letters, digits and `_`, starting with a letter or `_`. */
    public const string NAMESPACE_PATTERN = '/\A[A-Za-z_][A-Za-z0-9_]*\z/';

    /** @var array<string, \Closure(): array<array-key, mixed>> The builder of each namespace a source supplies. */
    private array $builders;

    /** @var array<string, bool> Whether the source of each namespace a source supplies is marked `ScopeInvariant`. */
    private array $invariant;

    /** @var \SineMacula\Laravel\Authorization\Context\AttributeNamespaces Builds each check's `subject` and `resource` namespaces. */
    private AttributeNamespaces $attributes;

    /** @var \SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker|null Judges each check's authentication requirements; null finds them unmet. */
    private ?AuthenticationRequirementChecker $requirements;

    /** @var \SineMacula\Laravel\Authorization\Evaluation\RequirementResults What the checker found in the request or job, reused by every check. */
    private RequirementResults $results;

    /**
     * Create a new check context factory.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthenticationContext  $authentication
     * @param  \SineMacula\Laravel\Authorization\Contracts\RequestContext  $request
     * @param  \SineMacula\Laravel\Authorization\Contracts\EnvironmentContext  $environment
     * @param  iterable<\SineMacula\Laravel\Authorization\Contracts\ContextSource>  $sources
     * @param  \SineMacula\Laravel\Authorization\Context\AttributeProviders|null  $attributes
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthenticationRequirementChecker|null  $requirements
     *
     * @throws \InvalidArgumentException
     */
    public function __construct(
        AuthenticationContext $authentication,
        RequestContext $request,
        EnvironmentContext $environment,
        iterable $sources = [],
        ?AttributeProviders $attributes = null,
        ?AuthenticationRequirementChecker $requirements = null,
    ) {
        $builders  = self::authenticationBuilders($authentication);
        $invariant = \array_fill_keys(\array_keys($builders), $authentication instanceof ScopeInvariant);

        foreach ($sources as $source) {
            $namespace = $source->namespace();

            self::assertClaimable($namespace, $builders, $source::class);

            $builders[$namespace]  = static fn (): array => self::namespaced($namespace, $source->values());
            $invariant[$namespace] = $source instanceof ScopeInvariant;
        }

        $builders['request']     = static fn (): array => self::namespaced('request', $request->values());
        $builders['environment'] = static fn (): array => self::namespaced('environment', $environment->values());

        $this->builders     = $builders;
        $this->invariant    = [...$invariant, 'request' => $request instanceof ScopeInvariant, 'environment' => $environment instanceof ScopeInvariant];
        $this->attributes   = new AttributeNamespaces($attributes);
        $this->requirements = $requirements;
        $this->results      = new RequirementResults;
    }

    /**
     * Make the context of one check, holding what the caller passes under
     * `input`, and the check's subject and resource under `subject` and
     * `resource`, judging its authentication requirements for the subject, whom
     * a resource policy's `principals` may name. A check of a bulk check reads
     * its resource's attributes through the batch's (see
     * `ResourceAttributeBatch`).
     *
     * @param  array<array-key, mixed>  $input
     * @param  \SineMacula\Laravel\Authorization\Subject|null  $subject
     * @param  \SineMacula\Laravel\Authorization\Support\ResourceReference|null  $resource
     * @param  \SineMacula\Laravel\Authorization\Context\ResourceAttributeBatch|null  $batch
     * @return \SineMacula\Laravel\Authorization\Evaluation\CheckContext
     */
    public function make(array $input = [], ?Subject $subject = null, ?ResourceReference $resource = null, ?ResourceAttributeBatch $batch = null): CheckContext
    {
        return new CheckContext(
            [self::INPUT => $input],
            [...$this->builders, ...$this->attributes->builders($subject, $resource, $batch)],
            new RequirementCheck($this->requirements, $subject, $this->results),
            $subject === null ? null : new PrincipalSelectors($subject),
        );
    }

    /**
     * Return every namespace a check's context holds besides `input`: those the
     * authentication context and the application's sources supply, `request`,
     * `environment`, `subject` and `resource`. What the caller passes can fill
     * none of them, so a caller that names one, as `authorization:why` refuses
     * its `--context` naming one, is trying to stand in for a trusted source.
     *
     * @return list<string>
     */
    public function trustedNamespaces(): array
    {
        return [...\array_keys($this->builders), ...ContextSource::ATTRIBUTE_NAMESPACES];
    }

    /**
     * Determine whether a namespace of a check about the subject depends on the
     * request alone, so `whereAuthorized()` may read it once for a query rather
     * than once per row: `input`, a namespace whose source is marked
     * `ScopeInvariant`, the subject's when its attribute provider is absent or
     * marked, and one no source supplies, which is always missing. The
     * resource's never is.
     *
     * @param  string  $namespace
     * @param  \SineMacula\Laravel\Authorization\Subject  $subject
     * @return bool
     */
    public function isScopeInvariant(string $namespace, Subject $subject): bool
    {
        return match ($namespace) {
            self::INPUT                  => true,
            AttributeProviders::RESOURCE => false,
            AttributeProviders::SUBJECT  => $this->attributes->isSubjectScopeInvariant($subject),
            default                      => $this->invariant[$namespace] ?? true,
        };
    }

    /**
     * Determine whether the requirement checker judges a requirement from the
     * request alone: there is none, so every requirement is unmet, or it is
     * marked `ScopeInvariant`.
     *
     * @return bool
     */
    public function isRequirementCheckScopeInvariant(): bool
    {
        return $this->requirements === null || $this->requirements instanceof ScopeInvariant;
    }

    /**
     * Return the one builder of every namespace the authentication context
     * supplies, refusing a reserved namespace other than `authentication`.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthenticationContext  $authentication
     * @return array<string, \Closure(): array<array-key, mixed>>
     *
     * @throws \InvalidArgumentException
     */
    private static function authenticationBuilders(AuthenticationContext $authentication): array
    {
        $builder  = static fn (): array => $authentication->values();
        $builders = ['authentication' => $builder];

        foreach (\array_diff($authentication->namespaces(), ['authentication']) as $namespace) {
            self::assertClaimable($namespace, $builders, $authentication::class);

            $builders[$namespace] = $builder;
        }

        return $builders;
    }

    /**
     * Refuse a namespace that is not a name, is reserved or is supplied by
     * another source.
     *
     * @param  string  $namespace
     * @param  array<string, \Closure(): array<array-key, mixed>>  $builders
     * @param  string  $source
     * @return void
     *
     * @throws \InvalidArgumentException
     */
    private static function assertClaimable(string $namespace, array $builders, string $source): void
    {
        $isClaimable = \preg_match(self::NAMESPACE_PATTERN, $namespace) === 1
            && !\in_array($namespace, ContextSource::RESERVED_NAMESPACES, true)
            && !isset($builders[$namespace]);

        if (!$isClaimable) {
            $reason = 'it is not a name, is reserved or is supplied by another source';

            throw new \InvalidArgumentException("Context source {$source} cannot supply the namespace '{$namespace}': {$reason}.");
        }
    }

    /**
     * Key a source's values by its namespace, leaving the namespace absent when
     * it supplies none.
     *
     * @param  string  $namespace
     * @param  array<array-key, mixed>  $values
     * @return array<string, array<array-key, mixed>>
     */
    private static function namespaced(string $namespace, array $values): array
    {
        return $values === [] ? [] : [$namespace => $values];
    }
}
