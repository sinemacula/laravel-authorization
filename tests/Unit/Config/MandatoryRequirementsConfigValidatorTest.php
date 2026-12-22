<?php

declare(strict_types = 1);

namespace Tests\Unit\Config;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authorization\Config\MandatoryRequirementsConfigValidator;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;

/**
 * Unit tests for the boot-time validator of the mandatory requirements.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(MandatoryRequirementsConfigValidator::class)]
final class MandatoryRequirementsConfigValidatorTest extends TestCase
{
    /**
     * Provide values that are refused, with the path and reason each names.
     *
     * @return iterable<string, array{mixed, string}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'not a map' => ['multifactor', '\'authorization.mandatory_requirements\': must be a map'];
        yield 'a list' => [[['multifactor' => []]], 'key \'0\' must be an action name or pattern'];
        yield 'a blank key' => [[' ' => null], 'key \' \' must be an action name or pattern'];
        yield 'a key with a NUL byte' => [["posts:\0" => null], 'must be an action name or pattern'];
        yield 'a key too long' => [[\str_repeat('a', \PHP_MAXPATHLEN) => null], 'must be an action name or pattern'];
        yield 'an unknown part' => [['posts:read' => ['sms' => []]], 'posts:read\': requirement names an unknown part \'sms\', or null for none.'];
        yield 'no parts' => [['posts:read' => []], '\'authorization.mandatory_requirements.posts:read\': requirement must map one or more parts'];
    }

    /**
     * A value of any other shape is refused, naming its path.
     *
     * @param  mixed  $value
     * @param  string  $message
     * @return void
     */
    #[DataProvider('refusedProvider')]
    public function testAMalformedValueIsRefused(mixed $value, string $message): void
    {
        $this->expectException(InvalidAuthorizationConfigException::class);
        $this->expectExceptionMessage($message);

        MandatoryRequirementsConfigValidator::validate($value);
    }

    /**
     * A map of action patterns to requirements or null is accepted, each
     * requirement built in the order given.
     *
     * @return void
     */
    public function testAMapOfRequirementsAndExemptionsIsAccepted(): void
    {
        $requirements = MandatoryRequirementsConfigValidator::requirements([
            'authorization:role.read' => null,
            'authorization:*'         => ['multifactor' => ['max_age' => 900], 'unrestricted' => []],
        ]);

        self::assertSame(['authorization:role.read', 'authorization:*'], \array_keys($requirements));
        self::assertNull($requirements['authorization:role.read']);
        self::assertSame(['multifactor', 'unrestricted'], $requirements['authorization:*']?->names());
        self::assertSame(900, $requirements['authorization:*']->maxAge('multifactor'));
    }
}
