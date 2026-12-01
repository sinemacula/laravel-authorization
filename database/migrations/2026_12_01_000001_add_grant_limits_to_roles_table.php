<?php

/**
 * Add the grant limits a declared role carries to the `roles` table: where it
 * may be granted and to which grantees, each null for no limit, as
 * `authorization:sync` writes them.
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

return new class extends Migration {
    /**
     * Run the migrations.
     *
     * @return void
     */
    public function up(): void
    {
        Schema::connection($this->getConnection())->table(TableNames::get('roles'), static function (Blueprint $blueprint): void {
            $blueprint->string('placement', 32)->nullable();
            $blueprint->string('grantees', 32)->nullable();
        });
    }

    /**
     * Reverse the migrations.
     *
     * @return void
     */
    public function down(): void
    {
        Schema::connection($this->getConnection())->table(TableNames::get('roles'), static function (Blueprint $blueprint): void {
            $blueprint->dropColumn(['placement', 'grantees']);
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
