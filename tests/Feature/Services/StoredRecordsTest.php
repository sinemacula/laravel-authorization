<?php

declare(strict_types = 1);

namespace Tests\Feature\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Authorization\Administration\ActingContext;
use SineMacula\Laravel\Authorization\Enums\GrantOutcome;
use SineMacula\Laravel\Authorization\Enums\GrantTarget;
use SineMacula\Laravel\Authorization\Exceptions\DependencyChangedException;
use SineMacula\Laravel\Authorization\Exceptions\InvalidGrantTargetException;
use SineMacula\Laravel\Authorization\Exceptions\UnwrittenGrantException;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Models\Policy;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Scopes\TenantScope;
use SineMacula\Laravel\Authorization\Services\Support\GrantChange;
use SineMacula\Laravel\Authorization\Services\Support\StoredRecords;
use SineMacula\Laravel\Authorization\Support\Reference;
use Tests\Concerns\CatchesRefusals;
use Tests\Concerns\RecordsRowLocks;
use Tests\Feature\Stubs\StubGrantee;
use Tests\TestCase;

/**
 * Feature tests for `StoredRecords`: the role, permission or policy a delegated
 * change hands out, read as stored.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(StoredRecords::class)]
final class StoredRecordsTest extends TestCase
{
    use CatchesRefusals, RecordsRowLocks;

    /**
     * The row is read again by its key, as a new instance, discarding what the
     * model in hand changed and did not save, whatever tenant scope is in
     * place, so a row another tenant owns is still read.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheRowIsReadAsStored(): void
    {
        $role       = Role::query()->withoutGlobalScopes()->create(['name' => 'editor', 'rank' => 7, 'tenant_type' => 'tenant', 'tenant_id' => 'a']);
        $role->rank = 0;

        $stored = TenantScope::within(new Reference('tenant', 'b'), null, static fn (): Role => StoredRecords::of('role', $role));

        self::assertNotSame($role, $stored);
        self::assertSame(7, $stored->rank);
        self::assertSame($role->getKey(), $stored->getKey());
        self::assertSame(0, $role->rank);
        self::assertSame($role, StoredRecords::forActor(GrantTarget::ROLE, $role, null));
        $delegated = StoredRecords::forActor(GrantTarget::ROLE, $role, ActingContext::for(StubGrantee::query()->create(['id' => 'actor'])));

        self::assertSame(7, $delegated->getAttribute('rank'));
    }

    /**
     * The rows of several models are read as stored, a table in one query, each
     * at its model's place; one that is gone is left out, and one of the same
     * class on another connection is read there.
     *
     * @return void
     */
    public function testSeveralModelsAreReadAsStoredTogether(): void
    {
        $first  = Role::query()->create(['name' => 'first', 'rank' => 1]);
        $second = Role::query()->create(['name' => 'second', 'rank' => 2]);
        $gone   = Role::query()->create(['name' => 'gone']);
        $policy = Policy::query()->create(['name' => 'policy', 'document' => ['statements' => []]]);

        DB::table('roles')->where('id', $gone->id)->delete();

        $first->rank = 9;

        DB::enableQueryLog();

        $stored = StoredRecords::each([2 => $second, 4 => $gone, 5 => $first, 7 => $policy, 8 => $first]);

        // One for each table, and one more look for the row that is gone.
        self::assertCount(3, DB::getQueryLog());

        \ksort($stored);

        self::assertSame([2, 5, 7, 8], \array_keys($stored));
        self::assertSame([$second->id, $first->id, $policy->id, $first->id], \array_values(\array_map(static fn (Model $row): mixed => $row->getKey(), $stored)));
        self::assertSame(1, $stored[5]->getAttribute('rank'));

        config()->set('database.connections.elsewhere', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);

        DB::connection('elsewhere')->statement('create table roles (id varchar primary key, name varchar)');
        DB::connection('elsewhere')->table('roles')->insert(['id' => $first->id, 'name' => 'elsewhere']);

        $elsewhere = Role::on('elsewhere')->withoutGlobalScopes()->findOrFail($first->id);
        $names     = \array_map(static fn (Model $row): mixed => $row->getAttribute('name'), StoredRecords::each([$elsewhere, $first]));

        self::assertSame(['elsewhere', 'first'], $names);
    }

    /**
     * Records are compared with their rows, a table in one locked query: ones
     * as stored pass, changes not saved and models of other classes are passed
     * over, and one whose row changed or is gone is refused.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRecordsAreComparedWithTheirRowsTogether(): void
    {
        $first  = Role::query()->create(['name' => 'first', 'rank' => 1])->refresh();
        $second = Role::query()->create(['name' => 'second'])->refresh();
        $policy = Policy::query()->create(['name' => 'policy', 'document' => ['statements' => []]])->refresh();
        $user   = StubGrantee::query()->create(['id' => 'user']);
        $locks  = $this->recordRowLocks();

        $first->rank = 9;

        StoredRecords::assertUnchanged($first, $second, $first, $policy, $user, new Role);

        self::assertSame(['roles', 'policies'], \array_column($locks->getArrayCopy(), 0));

        $refused = static function () use ($first, $second): bool {
            try {
                StoredRecords::assertUnchanged($first, $second);
            } catch (DependencyChangedException) {
                return true;
            }

            return false;
        };

        self::assertFalse($refused());

        DB::table('roles')->where('id', $second->id)->update(['rank' => 3]);

        self::assertTrue($refused());

        DB::table('roles')->where('id', $second->id)->delete();

        self::assertTrue($refused());
    }

    /**
     * A record read with some of its columns is compared by those alone.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARecordIsComparedByTheColumnsItHolds(): void
    {
        $id      = Role::query()->create(['name' => 'editor', 'rank' => 1])->id;
        $partial = Role::query()->select(['id', 'name'])->findOrFail($id);

        DB::table('roles')->where('id', $id)->update(['rank' => 2]);

        StoredRecords::assertUnchanged($partial);

        DB::table('roles')->where('id', $id)->update(['name' => 'author']);

        $this->expectException(DependencyChangedException::class);

        StoredRecords::assertUnchanged($partial);
    }

    /**
     * The model a caller handed a change takes on the record the change wrote:
     * its attributes, as the original, whether it exists and whether it was
     * just created; a model that is the record is returned as it is.
     *
     * @return void
     */
    public function testTheModelGivenTakesOnTheRecordWritten(): void
    {
        $given        = new Role(['name' => 'draft']);
        $given->rank  = 3;
        $record       = Role::query()->create(['name' => 'editor', 'rank' => 7]);
        $record->rank = 8;

        self::assertSame($given, StoredRecords::adopt($given, $record));
        self::assertSame($record->getAttributes(), $given->getAttributes());
        self::assertSame($record->getAttributes(), $given->getRawOriginal());
        self::assertTrue($given->exists);
        self::assertTrue($given->wasRecentlyCreated);

        $record->delete();

        StoredRecords::adopt($given, $record);

        self::assertFalse($given->exists);
        self::assertSame($record, StoredRecords::adopt($record, $record));
        self::assertSame(8, $record->rank);
    }

    /**
     * A model whose row is gone is refused as an invalid target of its kind.
     *
     * @return void
     */
    public function testARowThatIsGoneIsRefused(): void
    {
        $policy = Policy::query()->create(['name' => 'gone', 'document' => ['statements' => []]]);

        DB::table('policies')->where('id', $policy->getKey())->delete();

        try {
            StoredRecords::of('policy', $policy);
            self::fail('A policy whose row is gone was read.');
        } catch (InvalidGrantTargetException $exception) {
            self::assertSame('policy', $exception->getKind());
        }
    }

    /**
     * A change that wrote a row is returned as it is, and a grant that wrote
     * none is refused as its target's, when the target's row is gone, else as
     * the role's it is granted to, when that row is gone, else as not written,
     * each row read under a lock.
     *
     * @return void
     */
    public function testAGrantThatWroteNoRowIsRefusedAsWhatIsGone(): void
    {
        $role       = Role::query()->create(['name' => 'editor']);
        $permission = Permission::query()->create(['name' => 'posts:edit']);
        $change     = new GrantChange(GrantOutcome::GRANTED);
        $written    = static fn (Model|Reference $grantee): GrantChange => StoredRecords::written(null, 'permission', $permission, $grantee);
        $refusal    = static fn (Model|Reference $grantee): \Throwable => self::refusalOf(static fn (): GrantChange => $written($grantee));

        self::assertSame($change, StoredRecords::written($change, 'permission', $permission, $role));

        $unwritten = $refusal(new Reference('user', '1'));

        self::assertInstanceOf(UnwrittenGrantException::class, $unwritten);
        self::assertSame('grant of permission \'posts:edit\' to user:1', $unwritten->getGrant());
        self::assertSame(['permissions', 'roles'], $this->lockedTables(static function () use ($refusal, $role): void {
            self::assertInstanceOf(UnwrittenGrantException::class, $refusal($role));
        }));

        DB::table('roles')->where('id', $role->id)->delete();

        self::assertSame('role', self::kindOf($refusal($role)));

        DB::table('permissions')->where('id', $permission->id)->delete();

        self::assertSame('permission', self::kindOf($refusal($role)));
    }

    /**
     * Return the kind of grant the refusal refused the target of.
     *
     * @param  \Throwable  $refusal
     * @return string
     */
    private static function kindOf(\Throwable $refusal): string
    {
        self::assertInstanceOf(InvalidGrantTargetException::class, $refusal);

        return $refusal->getKind();
    }
}
