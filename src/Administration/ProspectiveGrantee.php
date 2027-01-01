<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Administration;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;
use SineMacula\Laravel\Authorization\Config\ModelClasses;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * A grantee that does not exist yet, known by its type alone: a distinct
 * subject holding nothing. It has no key, so it is no `Reference`, and no
 * service takes one to write a grant for.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class ProspectiveGrantee
{
    /** @var string The morph type the grantee will have, as `authorizable_type` stores it. */
    public string $type;

    /**
     * Create a new prospective grantee, of the model the morph type or class
     * names.
     *
     * @param  string  $type
     *
     * @throws \InvalidArgumentException
     */
    public function __construct(string $type)
    {
        $class = Relation::getMorphedModel($type) ?? $type;

        if (!\is_subclass_of($class, Model::class) || (new \ReflectionClass($class))->isAbstract() || \is_a($class, ModelClasses::get('role'), true)) {
            throw new \InvalidArgumentException('A prospective grantee is named by the morph type or class of a model other than the role.');
        }

        // A class is named by its morph type, so policies read one type for it.
        $this->type = (new $class)->getMorphClass();

        if (\strlen($this->type) > Reference::MAX_BYTES) {
            throw new \InvalidArgumentException('A prospective grantee\'s type is at most ' . Reference::MAX_BYTES . ' bytes.');
        }
    }
}
