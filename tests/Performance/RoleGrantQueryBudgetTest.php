<?php

declare(strict_types = 1);

namespace Tests\Performance;

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Services\RoleGrantQuery;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\MeasuresTime;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\TestCase;

/**
 * Query budget of the role grant query: one query for the grants and the tree's
 * own read of one tenant's ancestors, for one grantee with one grant as for the
 * most a call takes with thousands of grants in as many tenants.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RoleGrantQuery::class)]
final class RoleGrantQueryBudgetTest extends TestCase
{
    use MeasuresTime;

    /** @var int The tenants below the one root. */
    private const int TENANTS = 2500;

    /** @var int The tenants in one branch below the root. */
    private const int BRANCH = 50;

    /** @var float The most seconds the largest read takes. */
    private const float SECONDS = 5.0;

    /**
     * Each read costs the same queries for one grantee and one grant as for the
     * most grantees, each with ten grants, and at the bottom of the tree as at
     * the top.
     *
     * @return void
     */
    public function testTheCostIsIndependentOfTheGranteesTheirGrantsAndTheTree(): void
    {
        $this->populate();

        $query = app(RoleGrantQuery::class);
        $few   = [new Reference('user', 'few')];
        $many  = \array_map(static fn (int $index): Reference => new Reference('user', "many-{$index}"), \range(0, RoleGrantQuery::MAX_GRANTEES - 1));

        $reads = [
            'the root'     => [2, 10, static fn (array $grantees): array => $query->forTenant($grantees, new Reference('tenant', 'root'))],
            'a leaf'       => [2, 0, static fn (array $grantees): array => $query->forTenant($grantees, new Reference('tenant', 't-' . self::TENANTS))],
            'every tenant' => [1, 10, static fn (array $grantees): array => $query->acrossAllTenants($grantees)],
        ];

        foreach ($reads as $name => [$budget, $grants, $read]) {
            $small = $this->measured(static fn (): array => $read($few));
            $large = $this->measured(static fn (): array => $read($many));

            self::assertSame([$budget, 1], [\count($small['queries']), \count($small['answers'][0] ?? [])], $name);
            self::assertSame([$budget, RoleGrantQuery::MAX_GRANTEES], [\count($large['queries']), \count($large['answers'])], $name);
            self::assertCount($grants, $large['answers'][0] ?? [], $name);
            $this->assertWithinBudget(self::SECONDS, $large['seconds'], "The read of {$name} took {$large['seconds']}s.");
        }
    }

    /**
     * Put thousands of tenants under one root, in branches of a chain each, and
     * grant `few` one role at the root and each of the others ten roles in ten
     * tenants, never the last.
     *
     * @return void
     */
    private function populate(): void
    {
        $this->app?->instance(TenantTree::class, new ClosureTenantTree);

        $links = [self::link('root', 'root', 0)];

        for ($index = 1; $index <= self::TENANTS; $index++) {
            $depth   = ($index - 1) % self::BRANCH + 1;
            $links[] = self::link('root', "t-{$index}", $depth);

            for ($above = 0; $above < $depth; $above++) {
                $links[] = self::link('t-' . ($index - $above), "t-{$index}", $above);
            }
        }

        self::insert(ClosureTenantTree::TABLE, $links);

        DB::statement('create index role_grant_budget_links on ' . ClosureTenantTree::TABLE . ' (ancestor_type, ancestor_id, descendant_type, descendant_id)');

        $roles = \array_map(static fn (int $index): array => ['id' => (string) Str::uuid7(), 'name' => "role-{$index}"], \range(0, 9));

        self::insert('roles', $roles);

        $grants = [['role_id' => $roles[0]['id'], 'authorizable_type' => 'user', 'authorizable_id' => 'few', 'tenant_type' => 'tenant', 'tenant_id' => 'root']];

        for ($index = 0; $index < RoleGrantQuery::MAX_GRANTEES * 10; $index++) {
            $grants[] = [
                'role_id'           => $roles[$index % 10]['id'],
                'authorizable_type' => 'user',
                'authorizable_id'   => 'many-' . \intdiv($index, 10),
                'tenant_type'       => 'tenant',
                'tenant_id'         => 't-' . ($index % (self::TENANTS - self::BRANCH) + 1),
            ];
        }

        self::insert('authorizable_roles', $grants);
    }

    /**
     * Return a row of the closure table.
     *
     * @param  string  $ancestor
     * @param  string  $descendant
     * @param  int  $depth
     * @return array<string, int|string>
     */
    private static function link(string $ancestor, string $descendant, int $depth): array
    {
        return ['ancestor_type' => 'tenant', 'ancestor_id' => $ancestor, 'descendant_type' => 'tenant', 'descendant_id' => $descendant, 'depth' => $depth];
    }

    /**
     * Insert the rows in chunks a statement can bind.
     *
     * @param  string  $table
     * @param  list<array<string, mixed>>  $rows
     * @return void
     */
    private static function insert(string $table, array $rows): void
    {
        foreach (\array_chunk($rows, 150) as $chunk) {
            DB::table($table)->insert($chunk);
        }
    }

    /**
     * Run the read, and return its answers with the queries it ran and the
     * seconds it took.
     *
     * @param  \Closure(): array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>  $read
     * @return array{answers: array<array-key, list<\SineMacula\Laravel\Authorization\Services\RoleGrant>>, queries: list<string>, seconds: float}
     */
    private function measured(\Closure $read): array
    {
        $queries = [];

        DB::listen(static function (QueryExecuted $query) use (&$queries): void {
            $queries[] = $query->sql;
        });

        $start   = \microtime(true);
        $answers = $read();
        $seconds = \microtime(true) - $start;

        $this->app?->make('events')->forget(QueryExecuted::class);

        return ['answers' => $answers, 'queries' => $queries, 'seconds' => $seconds];
    }
}
