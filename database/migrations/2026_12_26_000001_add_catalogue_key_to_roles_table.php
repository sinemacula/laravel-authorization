<?php

/**
 * Add the key a declared role is identified by to the `roles` table, unique and
 * null for a role the application does not declare in code.
 *
 * The key compares its exact bytes on every database: on MySQL it is collated
 * `utf8mb4_0900_bin`, as the reference columns are (`ExactReferences`).
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */

declare(strict_types = 1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use SineMacula\Laravel\Authorization\Config\TableNames;
use SineMacula\Laravel\Authorization\Database\AuthorizationConnection;
use SineMacula\Laravel\Authorization\Database\ExactReferences;
use SineMacula\Laravel\Authorization\Support\CatalogueKey;

return new class extends Migration {
    /**
     * Run the migrations.
     *
     * @return void
     */
    public function up(): void
    {
        $table  = TableNames::get('roles');
        $schema = Schema::connection($this->getConnection());

        $schema->table($table, static function (Blueprint $blueprint) use ($schema, $table): void {
            $column = $blueprint->string('catalogue_key', CatalogueKey::MAX_LENGTH)->nullable();

            if ($schema->getConnection()->getDriverName() === 'mysql') {
                $column->charset(ExactReferences::CHARSET)->collation(ExactReferences::COLLATION);
            }

            $blueprint->unique('catalogue_key', $table . '_catalogue_key_unique');
        });
    }

    /**
     * Reverse the migrations.
     *
     * @return void
     */
    public function down(): void
    {
        $table = TableNames::get('roles');

        Schema::connection($this->getConnection())->table($table, static function (Blueprint $blueprint) use ($table): void {
            $blueprint->dropUnique($table . '_catalogue_key_unique');
            $blueprint->dropColumn('catalogue_key');
        });
    }

    /**
     * The connection the table lives on, the one the package's models read and
     * write it on: `authorization.connection`, or the default when unset.
     *
     * @return string|null
     */
    #[Override]
    public function getConnection(): ?string
    {
        return AuthorizationConnection::name();
    }
};
