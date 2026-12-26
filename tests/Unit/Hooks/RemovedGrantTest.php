<?php

declare(strict_types = 1);

namespace Tests\Unit\Hooks;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Hooks\GrantedTarget;
use SineMacula\Laravel\Authorization\Hooks\GrantRemoval;
use SineMacula\Laravel\Authorization\Hooks\GrantTerms;
use SineMacula\Laravel\Authorization\Hooks\RemovedGrant;
use SineMacula\Laravel\Authorization\Models\Role;
use SineMacula\Laravel\Authorization\Support\Operation;
use SineMacula\Laravel\Authorization\Support\Reference;

/**
 * Unit tests for `RemovedGrant` and `GrantRemoval`, what a grant call takes
 * away or narrows, as the removal hook is handed it.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RemovedGrant::class)]
#[CoversClass(GrantRemoval::class)]
#[CoversClass(GrantTerms::class)]
final class RemovedGrantTest extends TestCase
{
    /**
     * A grant taken away has no terms kept; one narrowed has. The key tells
     * apart every term held and kept, so a grant held otherwise has another.
     *
     * @return void
     */
    public function testTheKeyTellsEveryTermApart(): void
    {
        $day     = CarbonImmutable::parse('2026-07-01', 'UTC');
        $removed = self::change(new GrantTerms(true, null));
        $other   = self::change(new GrantTerms(true, $day));
        $kept    = self::change(new GrantTerms(true, null), new GrantTerms(false, null));

        self::assertTrue($removed->isRemoved());
        self::assertFalse($kept->isRemoved());
        self::assertSame($removed->key(), self::change(new GrantTerms(true, null))->key());
        self::assertNotSame($removed->key(), $other->key());
        self::assertNotSame($removed->key(), $kept->key());
    }

    /**
     * A change built from a target and terms names the target by reference and
     * its expiries as immutable instants in UTC.
     *
     * @return void
     */
    public function testAChangeIsBuiltFromTheTargetAndItsTerms(): void
    {
        $role = (new Role)->setRawAttributes(['id' => 'role-1', 'catalogue_key' => 'platform.admin'], true);
        $at   = new \DateTimeImmutable('2026-07-01 12:00:00', new \DateTimeZone('Europe/Paris'));

        $removed  = RemovedGrant::of('authorization:role.revoke', $role, null, 'web', [null, true]);
        $narrowed = RemovedGrant::of('authorization:role.grant', $role, null, null, [null, true], [$at, false]);

        self::assertEquals(new GrantedTarget($role->getMorphClass(), 'role-1', 'platform.admin'), $removed->target);
        self::assertSame('web', $removed->application);
        self::assertTrue($removed->isRemoved());
        $kept = $narrowed->kept;

        self::assertSame(['UTC', $at->getTimestamp(), false], [$kept?->expiresAt?->getTimezone()->getName(), $kept?->expiresAt?->getTimestamp(), $kept?->includeSubtree]);
    }

    /**
     * A removal carries the operation, its client and the grantee as named.
     *
     * @return void
     */
    public function testTheRemovalCarriesTheOperation(): void
    {
        $operation = Operation::begin(ip: '203.0.113.9', userAgent: 'agent');
        $grantee   = new Reference('user', 'u1');
        $at        = CarbonImmutable::now('UTC');
        $removal   = GrantRemoval::of($operation, $grantee, [self::change(new GrantTerms(true, null))], $at);

        self::assertSame([$operation->id, true, $grantee, $at], [$removal->operationId, $removal->isTrusted, $removal->grantee, $removal->observedAt]);
        self::assertSame(['203.0.113.9', 'agent'], [$removal->ip, $removal->userAgent]);
        self::assertCount(1, $removal->changes);
    }

    /**
     * Return the change of a role grant in a tenant held with the terms, to
     * those kept, or its removal.
     *
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantTerms  $held
     * @param  \SineMacula\Laravel\Authorization\Hooks\GrantTerms|null  $kept
     * @return \SineMacula\Laravel\Authorization\Hooks\RemovedGrant
     */
    private static function change(GrantTerms $held, ?GrantTerms $kept = null): RemovedGrant
    {
        return new RemovedGrant('authorization:role.revoke', new GrantedTarget('role', '1'), new Reference('tenant', 'acct1'), null, $held, $kept);
    }
}
