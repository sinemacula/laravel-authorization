<?php

declare(strict_types = 1);

namespace Tests\Feature\Database;

use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversNothing;
use Tests\TestCase;

/**
 * Feature tests for the migration adding a role's display name to the roles
 * table, on a roles table configured under a custom name, on every database.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversNothing]
final class RoleDisplayNameMigrationTest extends TestCase
{
    /** @var string The custom name of the roles table. */
    private const string ROLES = 'dn_roles';

    /** @var string The migration creating the roles table. */
    private const string CREATE_ROLES = '2026_04_14_000001_create_roles_table';

    /** @var string The migration under test. */
    private const string ADD_DISPLAY_NAME = '2026_12_25_000001_add_display_name_to_roles_table';

    /**
     * Point the package at a custom roles table and create it beside the one
     * the test process migrated, so the shared schema is never changed.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        /** @var \Illuminate\Config\Repository $config */
        $config = app(ConfigRepository::class);

        $config->set('authorization.tables.roles', self::ROLES);

        self::runMigration(self::CREATE_ROLES, 'up');
    }

    /**
     * Drop the custom table again, so a database whose schema changes are not
     * rolled back with the test's transaction is left as it was found.
     *
     * @return void
     */
    #[\Override]
    protected function tearDown(): void
    {
        self::runMigration(self::CREATE_ROLES, 'down');

        parent::tearDown();
    }

    /**
     * The migration adds the column empty for the roles there are, and its
     * reversal drops it again.
     *
     * @return void
     */
    public function testTheColumnIsAddedAndDropped(): void
    {
        DB::table(self::ROLES)->insert(['id' => (string) Str::uuid(), 'name' => 'editor']);

        self::runMigration(self::ADD_DISPLAY_NAME, 'up');

        self::assertSame([null], DB::table(self::ROLES)->pluck('display_name')->all());

        self::runMigration(self::ADD_DISPLAY_NAME, 'down');

        self::assertFalse(Schema::hasColumn(self::ROLES, 'display_name'));
    }

    /**
     * Run the migration in the direction given.
     *
     * @param  string  $file
     * @param  string  $direction
     * @return void
     */
    private static function runMigration(string $file, string $direction): void
    {
        $migration = require __DIR__ . '/../../../database/migrations/' . $file . '.php';

        \assert($migration instanceof Migration && \method_exists($migration, 'up') && \method_exists($migration, 'down'));

        $direction === 'up' ? $migration->up() : $migration->down();
    }
}
