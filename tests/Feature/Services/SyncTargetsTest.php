<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException;
use SineMacula\Laravel\Authorization\Exceptions\UnknownRoleException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Services\Support\SyncTargets;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for the resolution of the targets a sync lists.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SyncTargets::class)]
final class SyncTargetsTest extends TestCase
{
    /**
     * Each target yields its models at its place in the list: a name its held
     * rows, else the first; a model itself for trusted work, and its row as
     * stored for a delegated call, in two queries however many are listed.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testEachTargetYieldsItsModels(): void
    {
        $agnostic = Role::query()->create(['name' => 'editor']);
        $web      = Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        $viewer   = Role::query()->create(['name' => 'viewer', 'rank' => 5]);
        $actor    = ActingContext::for(StubGrantee::query()->create(['id' => 'actor']));
        $keys     = static fn (array $models): array => \array_map(static fn (Model $model): mixed => $model->getKey(), $models);

        $viewer->rank = 1;

        $trusted = \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, ['editor', $viewer], 'web', [$agnostic->id]));

        self::assertSame([[$agnostic->id], [$viewer->id]], \array_map($keys, $trusted));
        self::assertSame($viewer, $trusted[1][0]);

        DB::enableQueryLog();

        $delegated = \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, [$viewer, 'editor', $web, 'viewer'], 'web', actor: $actor));

        self::assertCount(2, DB::getQueryLog());
        self::assertSame([[$viewer->id], [$web->id], [$web->id], [$viewer->id]], \array_map($keys, $delegated));
        self::assertSame(5, $delegated[0][0]->getAttribute('rank'));
    }

    /**
     * A name keeps every held row of it, in the order the lookup ranks them,
     * and the first row only when none is held; given a tenant, among the rows
     * visible there.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testANameKeepsItsHeldRows(): void
    {
        $agnostic = Permission::query()->create(['name' => 'posts:edit']);
        $web      = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'web']);
        $api      = Permission::query()->create(['name' => 'posts:edit', 'guard' => 'api']);
        $owned    = Permission::query()->create(['name' => 'posts:edit', 'tenant_type' => 'tenant', 'tenant_id' => 'a']);
        $tenant   = new Reference('tenant', 'a');
        $keys     = static fn (array $held, ?Reference $in = null): array => \array_map(
            static fn (Model $model): mixed => $model->getKey(),
            \iterator_to_array(SyncTargets::resolve(GrantTarget::PERMISSION, ['posts:edit'], 'web', \array_values($held), $in))[0],
        );

        self::assertSame([$agnostic->id], $keys([$agnostic->id, $api->id]));
        self::assertSame([$web->id, $agnostic->id], $keys([$agnostic->id, $web->id]));
        self::assertSame([[$web->id], [$web->id]], [$keys([$api->id]), $keys([])]);
        self::assertSame([[$owned->id], [$agnostic->id]], [$keys([], $tenant), $keys([$agnostic->id], $tenant)]);
    }

    /**
     * Names a database may hold alike are each asked alone, and a policy is
     * refused by name.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNamesApartOnlyInCaseAreResolvedAlone(): void
    {
        Role::query()->create(['name' => 'editor', 'guard' => 'web']);
        Role::query()->create(['name' => 'Editor']);

        $alone = static fn (string $name): mixed => GrantTarget::ROLE->named($name, 'web', null)[0]->getKey();
        $found = \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, ['Editor', 'editor'], 'web'));

        self::assertSame([$alone('Editor'), $alone('editor')], [$found[0][0]->getKey(), $found[1][0]->getKey()]);

        $this->expectException(InvalidGrantTargetException::class);

        \iterator_to_array(SyncTargets::resolve(GrantTarget::POLICY, ['editor'], null));
    }

    /**
     * Each target keeps its key in the list, and a name listed twice is read
     * once, under the guard given rather than the default.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTargetsKeepTheirKeysAndTheGuardGiven(): void
    {
        Role::query()->create(['name' => 'editor', 'guard' => 'web']);

        $api   = Role::query()->create(['name' => 'editor', 'guard' => 'api']);
        $actor = ActingContext::for(StubGrantee::query()->create(['id' => 'actor']));

        DB::enableQueryLog();

        $trusted = \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, [3 => 'editor', 7 => $api, 9 => 'editor'], 'api'));

        self::assertCount(1, DB::getQueryLog());

        $delegated = \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, [3 => 'editor', 7 => $api], 'api', actor: $actor));

        self::assertSame([[3, 7, 9], [3, 7]], [\array_keys($trusted), \array_keys($delegated)]);
        self::assertSame($api->id, $trusted[3][0]->getKey());
    }

    /**
     * The first target in the list that cannot be resolved is the one refused.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheFirstTargetThatCannotBeResolvedIsRefused(): void
    {
        $actor = ActingContext::for(StubGrantee::query()->create(['id' => 'actor']));
        $gone  = Role::query()->create(['name' => 'gone']);

        DB::table('roles')->where('id', $gone->id)->delete();

        $refusalOf = static function (array $targets) use ($actor): string {
            try {
                \iterator_to_array(SyncTargets::resolve(GrantTarget::ROLE, \array_values($targets), null, actor: $actor));
            } catch (InvalidGrantTargetException|UnknownRoleException $exception) {
                return $exception::class;
            }

            self::fail('A target that cannot be resolved was yielded.');
        };

        self::assertSame(InvalidGrantTargetException::class, $refusalOf([$gone, 'ghost']));
        self::assertSame(UnknownRoleException::class, $refusalOf(['ghost', $gone]));
        self::assertSame(InvalidGrantTargetException::class, $refusalOf([42, 'ghost']));
    }
}
