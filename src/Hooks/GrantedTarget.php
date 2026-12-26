<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Hooks;

use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\Support\CatalogueKeys;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * The role, permission or policy a grant is of, as a hook sees it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class GrantedTarget
{
    /**
     * Create a new granted target.
     *
     * @param  string  $type
     * @param  string  $id
     * @param  string|null  $catalogueKey
     */
    public function __construct(

        /** The record's morph type. */
        public string $type,

        /** The record's id. */
        public string $id,

        /** The key a declared role is identified by; null for any other target. */
        public ?string $catalogueKey = null,
    ) {}

    /**
     * Return the target the model is, with the key it is stored with.
     *
     * @param  \Illuminate\Database\Eloquent\Model  $target
     * @return self
     *
     * @internal
     */
    public static function of(Model $target): self
    {
        $reference = Reference::of($target);

        return new self($reference->type, $reference->id, $target instanceof Role ? CatalogueKeys::of($target) : null);
    }
}
