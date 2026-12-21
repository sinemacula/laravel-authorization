<?php

declare(strict_types = 1);

namespace Tests\Unit\Evaluation;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Evaluation\MandatoryRequirements;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;

/**
 * Unit tests for the mandatory authentication requirement of each action.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(MandatoryRequirements::class)]
final class MandatoryRequirementsTest extends TestCase
{
    /**
     * An action named exactly takes its own entry, whatever pattern before it
     * also matches.
     *
     * @return void
     */
    public function testAnExactEntryBeatsAPattern(): void
    {
        $map = MandatoryRequirements::fromConfig([
            'authorization:*'          => ['multifactor' => []],
            'authorization:role.grant' => ['phishing_resistant' => ['max_age' => 300]],
        ]);

        self::assertSame(['phishing_resistant'], $map->for('authorization:role.grant')?->names());
        self::assertSame(300, $map->for('authorization:role.grant')->maxAge('phishing_resistant'));
        self::assertSame(['multifactor'], $map->for('authorization:role.revoke')?->names());
    }

    /**
     * Of the patterns, the first that matches gives the whole requirement;
     * entries never combine.
     *
     * @return void
     */
    public function testTheFirstMatchingPatternGivesTheWholeRequirement(): void
    {
        $map = MandatoryRequirements::fromConfig([
            'authorization:role.*' => ['multifactor' => []],
            'authorization:*'      => ['phishing_resistant' => []],
        ]);

        self::assertSame(['multifactor'], $map->for('authorization:role.grant')?->names());
        self::assertSame(['phishing_resistant'], $map->for('authorization:policy.attach')?->names());
    }

    /**
     * An entry mapped to null exempts the action from a broader pattern, and an
     * action no entry names has no requirement.
     *
     * @return void
     */
    public function testNullExemptsAnActionAndNoEntryRequiresNothing(): void
    {
        $map = MandatoryRequirements::fromConfig([
            'authorization:role.read' => null,
            'authorization:*'         => ['multifactor' => []],
        ]);

        self::assertNull($map->for('authorization:role.read'));
        self::assertNull($map->for('posts:read'));
        self::assertNotNull($map->for('authorization:role.grant'));
    }

    /**
     * A pattern matches as statements match actions, with backslashes compared
     * literally.
     *
     * @return void
     */
    public function testAPatternMatchesWithLiteralBackslashes(): void
    {
        $map = MandatoryRequirements::fromConfig(['posts:\*' => ['multifactor' => []]]);

        self::assertNotNull($map->for('posts:\x'));
        self::assertNull($map->for('posts:x'));
    }

    /**
     * An action looked up again gets the same requirement.
     *
     * @return void
     */
    public function testAnActionLookedUpAgainGetsTheSameRequirement(): void
    {
        $map = MandatoryRequirements::fromConfig(['posts:*' => ['multifactor' => []]]);

        self::assertSame($map->for('posts:read'), $map->for('posts:read'));
    }

    /**
     * Each entry is described in the order given, a pattern an earlier pattern
     * matches named as never applying.
     *
     * @return void
     */
    public function testEachEntryIsDescribedWithThePatternThatShadowsIt(): void
    {
        $map = MandatoryRequirements::fromConfig([
            'authorization:role.read' => null,
            'authorization:*'         => ['multifactor' => ['max_age' => 900]],
            'authorization:role.*'    => ['phishing_resistant' => []],
            'posts:*'                 => null,
            'posts:?'                 => null,
            'posts:e*'                => ['multifactor' => []],
            'comments:?'              => null,
            'comments:*'              => ['multifactor' => []],
        ]);

        self::assertSame([
            ['action' => 'authorization:role.read', 'requirement' => null, 'shadowed_by' => null],
            ['action' => 'authorization:*', 'requirement' => ['multifactor' => ['max_age' => 900]], 'shadowed_by' => null],
            ['action' => 'authorization:role.*', 'requirement' => ['phishing_resistant' => ['max_age' => null]], 'shadowed_by' => 'authorization:*'],
            ['action' => 'posts:*', 'requirement' => null, 'shadowed_by' => null],
            ['action' => 'posts:?', 'requirement' => null, 'shadowed_by' => 'posts:*'],
            ['action' => 'posts:e*', 'requirement' => ['multifactor' => ['max_age' => null]], 'shadowed_by' => 'posts:*'],
            ['action' => 'comments:?', 'requirement' => null, 'shadowed_by' => null],
            ['action' => 'comments:*', 'requirement' => ['multifactor' => ['max_age' => null]], 'shadowed_by' => null],
        ], $map->describe());
    }

    /**
     * A map of any other shape is refused.
     *
     * @return void
     */
    public function testAMalformedMapIsRefused(): void
    {
        $this->expectException(InvalidAuthorizationConfigException::class);

        MandatoryRequirements::fromConfig(['posts:read' => ['sms' => []]]);
    }
}
