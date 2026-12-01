<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authorization\Diagnostics\Checks;

use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Authorization\Config\AdministrationConfigValidator;
use SineMacula\Laravel\Authorization\Config\BreakGlassConfigValidator;
use SineMacula\Laravel\Authorization\Config\BulkConfigValidator;
use SineMacula\Laravel\Authorization\Config\CacheConfigValidator;
use SineMacula\Laravel\Authorization\Config\ConfigBlock;
use SineMacula\Laravel\Authorization\Config\EventConfigValidator;
use SineMacula\Laravel\Authorization\Config\IntegerSetting;
use SineMacula\Laravel\Authorization\Config\NamedEntryConfigValidator;
use SineMacula\Laravel\Authorization\Config\PolicyConfigValidator;
use SineMacula\Laravel\Authorization\Config\QueryScopingConfigValidator;
use SineMacula\Laravel\Authorization\Config\RankConfigValidator;
use SineMacula\Laravel\Authorization\Config\ReviewConfigValidator;
use SineMacula\Laravel\Authorization\Config\SwitchConfigValidator;
use SineMacula\Laravel\Authorization\Config\UsageConfigValidator;
use SineMacula\Laravel\Authorization\Diagnostics\IssueCollector;
use SineMacula\Laravel\Authorization\Evaluation\DecisionReporting;
use SineMacula\Laravel\Authorization\Evaluation\PolicyLimits;

/**
 * The structural checks of the blocks of plain settings: the switches, the
 * cache, the policy limits, the limits of query scoping, bulk checks,
 * administration and reviews, grant usage tracking, break-glass and the
 * decision events, each setting, and each sensitive action, on its own.
 *
 * The cache store is checked by name only; that it resolves through the cache
 * manager, which builds it, was checked as the application booted. So is each
 * sensitive action: whether it is declared, which reads the action catalogue,
 * was checked as the application booted, so a list naming any is marked
 * `checked_at_boot`.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class BlockChecks
{
    /** @var array<string, array<string, int>> The blocks of whole numbers, each setting mapped to the least it allows. */
    private const array WHOLE_NUMBERS = [
        QueryScopingConfigValidator::KEY   => ['max_anchors' => 1, 'max_scopes' => 1, 'max_attachments' => 1],
        BulkConfigValidator::KEY           => ['chunk_size' => 1],
        AdministrationConfigValidator::KEY => ['max_impact' => 1, 'retries' => 0],
        ReviewConfigValidator::KEY         => ['limit' => 1],
    ];

    /**
     * Create a new set of checks.
     *
     * @param  \SineMacula\Laravel\Authorization\Diagnostics\IssueCollector  $collector
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  array<array-key, mixed>  $config
     */
    public function __construct(

        /** What records each issue. */
        private IssueCollector $collector,

        /** The container the configured names are checked against. */
        private Container $container,

        /** The configuration checked. */
        private array $config,
    ) {}

    /**
     * Run the checks.
     *
     * @return void
     */
    public function run(): void
    {
        foreach (SwitchConfigValidator::SWITCHES as $switch) {
            $this->switch($switch);
        }

        $this->cache();
        $this->policies();

        foreach (self::WHOLE_NUMBERS as $path => $settings) {
            $this->wholeNumbers($path, $this->blockOf($path), $settings);
        }

        $this->usage();
        $this->breakGlass();
        $this->events();
    }

    /**
     * Check the switch's block and its `enabled` setting.
     *
     * @param  string  $switch
     * @return void
     */
    private function switch(string $switch): void
    {
        $path  = "authorization.{$switch}";
        $block = $this->read($path, $this->blockOf($path), SwitchConfigValidator::keys($switch));

        if ($block === null) {
            return;
        }

        $this->collector->verify("{$path}.enabled", static fn (): bool => SwitchConfigValidator::enabled($switch, $block));

        if ($switch !== 'rank') {
            return;
        }

        $roles = ConfigBlock::entry($block, RankConfigValidator::PEER_MANAGED_ROLES, []);

        $this->collector->verify("{$path}." . RankConfigValidator::PEER_MANAGED_ROLES, static fn (): array => RankConfigValidator::roles($roles));
    }

    /**
     * Check the cache block: the store's name, the lifetime and the prefix. A
     * store named is marked as checked at boot, where it was resolved.
     *
     * @return void
     */
    private function cache(): void
    {
        $block = $this->read(CacheConfigValidator::KEY, $this->blockOf(CacheConfigValidator::KEY), CacheConfigValidator::SETTINGS);

        if ($block === null) {
            return;
        }

        $store  = ConfigBlock::entry($block, 'store', null);
        $ttl    = ConfigBlock::entry($block, 'ttl', CacheConfigValidator::TTL);
        $prefix = ConfigBlock::entry($block, 'prefix', CacheConfigValidator::PREFIX);
        $tokens = ConfigBlock::entry($block, 'token_ttl', null);
        $named  = $this->collector->verify(CacheConfigValidator::KEY . '.store', static fn (): ?string => CacheConfigValidator::storeName($store));

        if ($named && $store !== null) {
            $this->collector->checkedAtBoot(CacheConfigValidator::KEY . '.store');
        }

        $this->collector->verify(CacheConfigValidator::KEY . '.ttl', static fn (): int => CacheConfigValidator::ttl($ttl));
        $this->collector->verify(CacheConfigValidator::KEY . '.prefix', static fn (): string => CacheConfigValidator::prefix($prefix));
        $this->collector->verify(CacheConfigValidator::KEY . '.token_ttl', static fn (): ?int => CacheConfigValidator::tokenTtl($tokens));
    }

    /**
     * Check the policies block and each limit it sets.
     *
     * @return void
     */
    private function policies(): void
    {
        $block = $this->read(PolicyConfigValidator::KEY, $this->blockOf(PolicyConfigValidator::KEY), PolicyConfigValidator::SETTINGS);

        if ($block === null) {
            return;
        }

        $this->wholeNumbers(PolicyConfigValidator::KEY . '.limits', ConfigBlock::entry($block, 'limits', []), \array_fill_keys(PolicyLimits::KEYS, 1));
    }

    /**
     * Check a block of whole numbers, each setting it sets against the least it
     * allows; a setting left out takes its default.
     *
     * @param  string  $path
     * @param  mixed  $value
     * @param  array<string, int>  $settings
     * @return void
     */
    private function wholeNumbers(string $path, mixed $value, array $settings): void
    {
        $block = $this->read($path, $value, \array_keys($settings));

        foreach (\array_intersect_key($block ?? [], $settings) as $key => $number) {
            $least = $settings[$key];

            $this->collector->verify("{$path}.{$key}", static fn (): int => IntegerSetting::require("{$path}.{$key}", $number, $least));
        }
    }

    /**
     * Check the usage block: the switch, the whole numbers and the names, then
     * that the queue connection named is configured, which depends on its name
     * being one.
     *
     * @return void
     */
    private function usage(): void
    {
        $block = $this->read(UsageConfigValidator::KEY, $this->blockOf(UsageConfigValidator::KEY), UsageConfigValidator::SETTINGS);

        if ($block === null) {
            return;
        }

        if (\array_key_exists('enabled', $block)) {
            $this->collector->verify(UsageConfigValidator::KEY . '.enabled', static fn (): bool => UsageConfigValidator::enabled($block['enabled']));
        }

        foreach (\array_intersect_key($block, UsageConfigValidator::WHOLE) as $setting => $value) {
            $this->collector->verify(UsageConfigValidator::KEY . ".{$setting}", static fn (): int => UsageConfigValidator::whole($setting, $value));
        }

        $connection = ConfigBlock::entry($block, 'connection', null);
        $queue      = ConfigBlock::entry($block, 'queue', null);
        $container  = $this->container;

        $named = $this->collector->verify(UsageConfigValidator::KEY . '.connection', static fn (): ?string => UsageConfigValidator::name('connection', $connection));

        $this->collector->verify(UsageConfigValidator::KEY . '.queue', static fn (): ?string => UsageConfigValidator::name('queue', $queue));

        if (!$named) {
            return;
        }

        $this->collector->verify(UsageConfigValidator::KEY . '.connection', static function () use ($connection, $container): void {
            NamedEntryConfigValidator::queueConnection($connection, $container);
        });
    }

    /**
     * Check the break-glass block: the switch, the global maximum, each
     * emergency role against it, which depends on it being accepted, the
     * justification codes and the note's settings.
     *
     * @return void
     */
    private function breakGlass(): void
    {
        $path  = BreakGlassConfigValidator::KEY;
        $block = $this->read($path, $this->blockOf($path), BreakGlassConfigValidator::SETTINGS);

        if ($block === null) {
            return;
        }

        $enabled = ConfigBlock::entry($block, 'enabled', false);
        $codes   = ConfigBlock::entry($block, 'justifications', []);
        $length  = ConfigBlock::entry($block, 'note_max_length', BreakGlassConfigValidator::NOTE_MAX_LENGTH);

        $this->collector->verify("{$path}.enabled", static fn (): bool => BreakGlassConfigValidator::enabled($enabled));
        $this->emergencyRoles($block);
        $this->collector->verify("{$path}.justifications", static fn (): array => BreakGlassConfigValidator::justifications($codes, $enabled === true));

        if (\array_key_exists('notes', $block)) {
            $this->collector->verify("{$path}.notes", static fn (): bool => BreakGlassConfigValidator::notes($block['notes']));
        }

        $this->collector->verify("{$path}.note_max_length", static fn (): int => BreakGlassConfigValidator::noteMaxLength($length));
    }

    /**
     * Check the break-glass global maximum, then each emergency role on its own
     * against it, the roles skipped when the maximum is refused.
     *
     * @param  array<array-key, mixed>  $block
     * @return void
     */
    private function emergencyRoles(array $block): void
    {
        $path    = BreakGlassConfigValidator::KEY;
        $maximum = ConfigBlock::entry($block, 'max_minutes', BreakGlassConfigValidator::MAX_MINUTES);

        if (!$this->collector->verify("{$path}.max_minutes", static fn (): int => BreakGlassConfigValidator::maxMinutes($maximum))) {
            $this->collector->skip("{$path}.roles", "{$path}.max_minutes");

            return;
        }

        $limit = BreakGlassConfigValidator::maxMinutes($maximum);
        $role  = static fn (int|string $name, mixed $settings): int => BreakGlassConfigValidator::role($name, $settings, $limit);

        $this->collector->verifyEntries("{$path}.roles", ConfigBlock::entry($block, 'roles', []), $role);
    }

    /**
     * Check the events block and the decision events' settings it sets.
     *
     * @return void
     */
    private function events(): void
    {
        $events = $this->read(EventConfigValidator::KEY, $this->blockOf(EventConfigValidator::KEY), EventConfigValidator::KEYS);
        $block  = $events === null ? null : $this->read(EventConfigValidator::DECISIONS, ConfigBlock::entry($events, 'decisions', []), EventConfigValidator::SETTINGS);

        if ($block === null) {
            return;
        }

        foreach (EventConfigValidator::SWITCHES as $setting) {
            if (!\array_key_exists($setting, $block)) {
                continue;
            }

            $value = $block[$setting];

            $this->collector->verify(EventConfigValidator::DECISIONS . ".{$setting}", static fn (): bool => EventConfigValidator::isReported($setting, $value));
        }

        $allows = ConfigBlock::entry($block, 'allows', DecisionReporting::SENSITIVE);

        $this->collector->verify(EventConfigValidator::DECISIONS . '.allows', static fn (): string => EventConfigValidator::allows($allows));
        $this->sensitiveActions(ConfigBlock::entry($block, 'sensitive_actions', []));
    }

    /**
     * Check each sensitive action, then that they are a list, marking the list
     * as checked at boot when it names any and every check passed.
     *
     * @param  mixed  $actions
     * @return void
     */
    private function sensitiveActions(mixed $actions): void
    {
        $path = EventConfigValidator::SENSITIVE_ACTIONS;

        if (!$this->collector->verifyEntries($path, $actions, EventConfigValidator::sensitiveAction(...))) {
            return;
        }

        if (!$this->collector->verify($path, static fn (): array => EventConfigValidator::sensitiveActions($actions)) || $actions === []) {
            return;
        }

        $this->collector->checkedAtBoot($path);
    }

    /**
     * Return the block under the path, refused when it is not an array, each
     * setting it defines then skipped, null in that case.
     *
     * @param  string  $path
     * @param  mixed  $value
     * @param  list<string>  $keys
     * @return array<array-key, mixed>|null
     */
    private function read(string $path, mixed $value, array $keys): ?array
    {
        $block = $this->collector->block($path, $value, $keys);

        if ($block === null) {
            $this->collector->skipBlock($path, $keys);
        }

        return $block;
    }

    /**
     * Return the value the configuration sets for the block under the path, an
     * empty block when it leaves it out.
     *
     * @param  string  $path
     * @return mixed
     */
    private function blockOf(string $path): mixed
    {
        return ConfigBlock::entry($this->config, \substr($path, \strlen('authorization.')), []);
    }
}
