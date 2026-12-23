<?php

declare(strict_types = 1);

namespace Tests\Performance;

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Reviews\ApplicationSelector;
use SineMacula\Laravel\Authorization\Services\HeldActionQuery;
use SineMacula\Laravel\Authorization\Subject;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Authorization\Support\SubjectTenant;
use Tests\Concerns\MeasuresTime;
use Tests\Feature\Stubs\StubGrantee;
use Tests\Fixtures\QueryScoping\ClosureTenantTree;
use Tests\Fixtures\TenantTrees\ParentTenantTree;
use Tests\TestCase;

/**
 * Query budget of the held action query: one query when permissions answer
 * every pair, and three when policies are read, for one pair and one grant as
 * for a hundred pairs, thousands of tenants and grants, a deep hierarchy and
 * many actions.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(HeldActionQuery::class)]
final class HeldActionQueryBudgetTest extends TestCase
{
    use MeasuresTime;

    /** @var int The tenants below the one root. */
    private const int TENANTS = 3000;

    /** @var float The most seconds the largest question takes: a few on a slow runner, but over forty when a database scans the ancestors for each route. */
    private const float SECONDS = 10.0;

    /**
     * A question about a hundred pairs under a root of thousands of tenants,
     * for a principal with a role grant in a thousand of them, costs the
     * queries of the smallest question, whether permissions answer it or
     * policies are read.
     *
     * @return void
     */
    public function testTheCostIsIndependentOfWhatIsAsked(): void
    {
        $this->populate();

        $few  = self::pairs('few', 1);
        $many = self::pairs('many', 100);

        foreach (['posts:create' => 1, 'posts:publish' => 2] as $action => $budget) {
            $small = $this->measured($few, [$action]);
            $large = $this->measured($many, [$action, ...\array_map(static fn (int $index): string => "posts:other-{$index}", \range(1, 200))]);

            self::assertSame([[true], $budget], [$small['answers'], \count($small['queries'])], $action);
            self::assertSame([\array_fill(0, 100, true), $budget], [$large['answers'], \count($large['queries'])], $action);
            $this->assertWithinBudget(self::SECONDS, $large['seconds'], "The question about {$action} took {$large['seconds']}s.");
        }
    }

    /**
     * A question nothing answers costs two queries as well.
     *
     * @return void
     */
    public function testAQuestionNobodyAnswersCostsTwoQueries(): void
    {
        $this->populate(false);

        $measured = $this->measured(self::pairs('many', 100), ['posts:publish']);

        self::assertSame([\array_fill(0, 100, false), 2], [$measured['answers'], \count($measured['queries'])]);
    }

    /**
     * Put thousands of tenants under one root, five levels deep, and grant
     * `few` one role at the root and `many` one of forty roles in each of a
     * thousand tenants. The roles inherit from one ten levels up that carries
     * the permission and, when asked for, holds the policy.
     *
     * @param  bool  $isPolicied
     * @return void
     */
    private function populate(bool $isPolicied = true): void
    {
        config()->set('authorization.hierarchy.enabled', true);

        $this->app?->instance(TenantTree::class, new ParentTenantTree);

        $links = [];

        for ($index = 1; $index <= self::TENANTS; $index++) {
            $parent  = $index <= 5 ? 0 : \intdiv($index - 1, 5);
            $links[] = ['ancestor_type' => 'tenant', 'ancestor_id' => "t-{$parent}", 'descendant_type' => 'tenant', 'descendant_id' => "t-{$index}", 'depth' => 1];
        }

        self::insert(ClosureTenantTree::TABLE, $links);

        DB::statement('create index held_budget_links on ' . ClosureTenantTree::TABLE . ' (descendant_type, descendant_id)');

        $type  = (new StubGrantee)->getMorphClass();
        $chain = \array_map(static fn (): string => (string) Str::uuid7(), \range(0, 9));
        $held  = \array_map(static fn (): string => (string) Str::uuid7(), \range(0, 39));
        $roles = [];

        foreach ($chain as $level => $id) {
            $roles[] = ['id' => $id, 'name' => "level-{$level}", 'parent_id' => $chain[$level - 1] ?? null];
        }

        self::insert('roles', [...$roles, ...\array_map(static fn (string $id): array => ['id' => $id, 'name' => $id, 'parent_id' => $chain[9]], $held)]);

        $top = Role::query()->findOrFail($chain[0]);

        $top->givePermission(Permission::create(['name' => 'posts:create']));

        if ($isPolicied) {
            $top->attachPolicy(Policy::create(['name' => 'publishing', 'document' => ['statements' => [['effect' => 'allow', 'actions' => ['posts:publish']]]]]));
        }

        $grant = static fn (string $grantee, int $index): array => [
            'role_id'           => $held[$index % 40],
            'authorizable_type' => $type,
            'authorizable_id'   => $grantee,
            'tenant_type'       => 'tenant',
            'tenant_id'         => "t-{$index}",
            'include_subtree'   => true,
        ];

        StubGrantee::create(['id' => 'few']);
        StubGrantee::create(['id' => 'many']);

        self::insert('authorizable_roles', [$grant('few', 0), ...\array_map(static fn (int $index): array => $grant('many', $index * 3), \range(1, 1000))]);
    }

    /**
     * Return the number of pairs of the grantee, the first with the root, whose
     * subtree is every tenant, and the others with the tenants nearest it.
     *
     * @param  string  $grantee
     * @param  int  $count
     * @return list<\SineMacula\Laravel\Authorization\Support\SubjectTenant>
     */
    private static function pairs(string $grantee, int $count): array
    {
        $subject = new Subject(StubGrantee::query()->findOrFail($grantee));

        return \array_map(static fn (int $index): SubjectTenant => new SubjectTenant($subject, new Reference('tenant', "t-{$index}")), \range(0, $count - 1));
    }

    /**
     * Ask the question, and return its answers with the queries it ran and the
     * seconds it took.
     *
     * @param  list<\SineMacula\Laravel\Authorization\Support\SubjectTenant>  $pairs
     * @param  list<string>  $actions
     * @return array{answers: array<array-key, bool>, queries: list<string>, seconds: float}
     */
    private function measured(array $pairs, array $actions): array
    {
        $queries = [];

        DB::listen(static function (QueryExecuted $query) use (&$queries): void {
            $queries[] = $query->sql;
        });

        $start   = \microtime(true);
        $answers = app(HeldActionQuery::class)->anyWithin($pairs, $actions, ApplicationSelector::any());
        $seconds = \microtime(true) - $start;

        $this->app?->make('events')->forget(QueryExecuted::class);

        return ['answers' => $answers, 'queries' => $queries, 'seconds' => $seconds];
    }

    /**
     * Insert the rows a chunk at a time.
     *
     * @param  string  $table
     * @param  list<array<string, mixed>>  $rows
     * @return void
     */
    private static function insert(string $table, array $rows): void
    {
        foreach (\array_chunk($rows, 500) as $chunk) {
            DB::table($table)->insert($chunk);
        }
    }
}
