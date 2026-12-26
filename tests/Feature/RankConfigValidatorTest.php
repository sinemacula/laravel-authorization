<?php

declare(strict_types = 1);

namespace Tests\Feature;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authorization\Config\RankConfigValidator;
use SineMacula\Laravel\Authorization\Exceptions\InvalidAuthorizationConfigException;
use Tests\TestCase;

/**
 * Feature tests for `RankConfigValidator`, the reader of the roles whose
 * holders may manage them at their own rank.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(RankConfigValidator::class)]
final class RankConfigValidatorTest extends TestCase
{
    /** @var string The path of the setting. */
    private const string PATH = 'authorization.rank.peer_managed_roles';

    /**
     * A list of entries each a role key or setting a name and a guard, null
     * among them, is read as it is; an empty list lists none.
     *
     * @return void
     */
    public function testAListOfNamesAndGuardsIsRead(): void
    {
        $roles = [['name' => 'owner', 'guard' => 'web'], ['name' => 'owner', 'guard' => null], 'platform.owner'];

        self::assertSame($roles, RankConfigValidator::roles($roles));
        self::assertSame([], RankConfigValidator::roles([]));
        self::assertSame(['name', 'guard'], RankConfigValidator::ENTRY);
    }

    /**
     * Return each malformed setting, with the path it is refused under, the
     * code and why.
     *
     * @return iterable<string, array{mixed, string, string, string}>
     */
    public static function refusedSettings(): iterable
    {
        $string   = 'expected a non-empty string, got ';
        $nullable = 'expected a non-empty string or null, got ';

        yield 'null' => [null, self::PATH, 'invalid_type', 'expected a list of roles, got \'null\' (null).'];
        yield 'a name' => ['owner', self::PATH, 'invalid_type', 'expected a list of roles, got \'owner\' (string).'];
        yield 'a map' => [['top' => ['name' => 'owner', 'guard' => null]], self::PATH, 'invalid_type', 'expected a list of roles, got \'array\' (array).'];
        yield 'an entry that is a number' => [[1], self::PATH . '.0', 'invalid_type', 'expected an array, got 1 (int).'];
        yield 'an entry that is no role key' => [['Owner'], self::PATH . '.0', 'invalid_value', 'expected a role key, such as \'platform.admin\', got \'Owner\' (string).'];
        $tenanted = [['name' => 'owner', 'guard' => null, 'tenant' => 'a']];

        yield 'an entry with an unknown key' => [$tenanted, self::PATH . '.0.tenant', 'unknown_key', 'unknown key \'tenant\'; expected one of name, guard.'];
        yield 'an entry without a name' => [[['guard' => 'web']], self::PATH . '.0.name', 'required', '\'name\' is required.'];
        yield 'an entry without a guard' => [[['name' => 'owner']], self::PATH . '.0.guard', 'required', '\'guard\' is required.'];
        yield 'an empty name' => [[['name' => '', 'guard' => null]], self::PATH . '.0.name', 'invalid_type', $string . '\'\' (string).'];
        yield 'a null name' => [[['name' => null, 'guard' => null]], self::PATH . '.0.name', 'invalid_type', $string . '\'null\' (null).'];
        yield 'a name that is a number' => [[['name' => 1, 'guard' => null]], self::PATH . '.0.name', 'invalid_type', $string . '1 (int).'];
        yield 'an empty guard' => [[['name' => 'owner', 'guard' => '']], self::PATH . '.0.guard', 'invalid_type', $nullable . '\'\' (string).'];
        yield 'a guard that is a switch' => [[['name' => 'owner', 'guard' => false]], self::PATH . '.0.guard', 'invalid_type', $nullable . 'false (bool).'];
        yield 'a later entry' => [[['name' => 'owner', 'guard' => null], ['name' => 'admin']], self::PATH . '.1.guard', 'required', '\'guard\' is required.'];
    }

    /**
     * A setting that is not a list of entries each setting exactly a non-empty
     * name and a guard that is null or non-empty is refused under the path of
     * what is wrong.
     *
     * @param  mixed  $value
     * @param  string  $path
     * @param  string  $code
     * @param  string  $reason
     * @return void
     */
    #[DataProvider('refusedSettings')]
    public function testAMalformedSettingIsRefused(mixed $value, string $path, string $code, string $reason): void
    {
        try {
            RankConfigValidator::roles($value);

            self::fail('The setting was accepted.');
        } catch (InvalidAuthorizationConfigException $exception) {
            self::assertSame([$path, $code, $reason], [$exception->getConfigKey(), $exception->getIssue()->value, $exception->getReason()]);
        }
    }

    /**
     * The roles are read from the configuration as it stands, empty when it
     * leaves them out, and one changed after boot to something malformed is
     * refused rather than read.
     *
     * @return void
     */
    public function testTheRolesAreReadAsTheConfigurationStands(): void
    {
        $config = $this->app?->make(ConfigRepository::class);

        self::assertNotNull($config);
        self::assertSame([], RankConfigValidator::peerManagedRoles());

        $config->set('authorization.rank.peer_managed_roles', [['name' => 'owner', 'guard' => 'web']]);

        self::assertSame([['name' => 'owner', 'guard' => 'web']], RankConfigValidator::peerManagedRoles());

        $config->set('authorization.rank', ['enabled' => true]);

        self::assertSame([], RankConfigValidator::peerManagedRoles($config));

        $config->set('authorization.rank.peer_managed_roles', 'owner');

        $this->expectException(InvalidAuthorizationConfigException::class);

        RankConfigValidator::peerManagedRoles();
    }
}
