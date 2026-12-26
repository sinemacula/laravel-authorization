<?php

declare(strict_types = 1);

namespace Tests\Concerns;

use Illuminate\Support\Facades\DB;
use SineMacula\Laravel\Authorization\Models\Role;

/**
 * Stores a role with a catalogue key, as an earlier sync would have left it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 *
 * @phpstan-require-extends \Tests\TestCase
 */
trait StoresDeclaredRoles
{
    /**
     * Store a platform system role with the key.
     *
     * @param  string  $key
     * @param  string  $name
     * @param  array<string, mixed>  $attributes
     * @return \SineMacula\Laravel\Authorization\Models\Role
     */
    protected static function declaredRole(string $key, string $name, array $attributes = []): Role
    {
        $role = Role::query()->forceCreate(['name' => $name, 'is_system' => true, ...$attributes]);

        DB::table('roles')->where('id', $role->id)->update(['catalogue_key' => $key]);

        return $role->refresh();
    }
}
