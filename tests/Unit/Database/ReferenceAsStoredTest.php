<?php

declare(strict_types = 1);

namespace Tests\Unit\Database;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Database\ReferenceAsStored;
use Tests\Concerns\CompilesQueries;

/**
 * Unit tests for a part of a reference read as the package stores one.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ReferenceAsStored::class)]
final class ReferenceAsStoredTest extends TestCase
{
    use CompilesQueries;

    /**
     * A column, wrapped by the grammar, and a bound value are read in the
     * stored collation and length on MySQL, and as they are elsewhere.
     *
     * @return void
     */
    public function testAPartIsReadAsStoredOnMySqlAlone(): void
    {
        $compiled = [];

        foreach (self::drivers() as $driver) {
            $grammar = self::queryOn($driver, 'tree')->getGrammar();

            $compiled[$driver] = [(new ReferenceAsStored('tree.id'))->getValue($grammar), (new ReferenceAsStored)->getValue($grammar)];
        }

        self::assertSame([
            'sqlite' => ['"tree"."id"', '?'],
            'pgsql'  => ['"tree"."id"', '?'],
            'mysql'  => [
                'coalesce(cast(`tree`.`id` as char(191) character set utf8mb4) collate utf8mb4_0900_bin, \'\')',
                'coalesce(cast(? as char(191) character set utf8mb4) collate utf8mb4_0900_bin, \'\')',
            ],
            'mariadb' => ['`tree`.`id`', '?'],
        ], $compiled);
    }
}
