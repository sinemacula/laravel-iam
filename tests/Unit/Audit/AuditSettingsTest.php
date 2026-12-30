<?php

declare(strict_types = 1);

namespace Tests\Unit\Audit;

use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Iam\Audit\AuditSettings;

/**
 * Unit tests for the mappers' switch and audit-log's `require_registered` rule.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(AuditSettings::class)]
final class AuditSettingsTest extends TestCase
{
    /**
     * Each switch reads its shipped key, which is on by default, and no other.
     *
     * @return void
     */
    public function testTheKeysAreTheShippedConfigurations(): void
    {
        $shipped = require dirname(__DIR__, 3) . '/config/iam.php';

        self::assertIsArray($shipped);

        $config   = new Repository(['iam' => $shipped]);
        $settings = new AuditSettings($config);

        self::assertTrue($config->get('iam.audit.mappers'));
        self::assertTrue($config->get('iam.audit.refreshes'));
        self::assertTrue($settings->mapsEvents());
        self::assertTrue($settings->recordsRefreshes());

        $config->set('iam.audit.refreshes', false);

        self::assertTrue($settings->mapsEvents());
        self::assertFalse($settings->recordsRefreshes());

        $config->set('iam.audit.mappers', false);

        self::assertFalse($settings->mapsEvents());
    }

    /**
     * Rows of `[value, on]` a switch may hold.
     *
     * @return iterable<string, array{0: mixed, 1: bool}>
     */
    public static function provideSwitches(): iterable
    {
        yield 'unset' => [null, true];

        yield 'empty' => ['', true];

        yield 'true' => [true, true];

        yield 'one' => ['1', true];

        yield 'on' => ['on', true];

        yield 'unrecognised' => ['maybe', true];

        yield 'false' => [false, false];

        yield 'false as text' => ['false', false];

        yield 'zero' => ['0', false];

        yield 'off' => ['off', false];

        yield 'no' => ['no', false];
    }

    /**
     * A switch is off only for a value that says off.
     *
     * @param  mixed  $value
     * @param  bool  $on
     * @return void
     */
    #[DataProvider('provideSwitches')]
    public function testASwitchIsOffOnlyWhenItSaysSo(mixed $value, bool $on): void
    {
        $settings = new AuditSettings(new Repository(['iam' => ['audit' => ['mappers' => $value, 'refreshes' => $value]]]));

        self::assertSame($on, $settings->mapsEvents());
        self::assertSame($on, $settings->recordsRefreshes());
    }

    /**
     * Rows of `[value, on]` audit-log's rule may hold.
     *
     * @return iterable<string, array{0: mixed, 1: bool}>
     */
    public static function provideRequireRegistered(): iterable
    {
        yield 'true' => [true, true];

        yield 'false' => [false, false];

        yield 'true as text' => ['true', false];

        yield 'one' => [1, false];

        yield 'null' => [null, false];
    }

    /**
     * Audit-log's rule is on only while it is `true`.
     *
     * @param  mixed  $value
     * @param  bool  $on
     * @return void
     */
    #[DataProvider('provideRequireRegistered')]
    public function testUnregisteredCodesAreRefusedOnlyWhileTheRuleIsTrue(mixed $value, bool $on): void
    {
        $settings = new AuditSettings(new Repository(['audit-log' => ['definitions' => ['require_registered' => $value]]]));

        self::assertSame('audit-log.definitions.require_registered', AuditSettings::REQUIRE_REGISTERED);
        self::assertSame($on, $settings->refusesUnregisteredCodes());
    }

    /**
     * Unset, the rule is off, and it is read when asked.
     *
     * @return void
     */
    public function testTheRuleIsReadWhenAsked(): void
    {
        $config   = new Repository([]);
        $settings = new AuditSettings($config);

        self::assertFalse($settings->refusesUnregisteredCodes());

        $config->set(AuditSettings::REQUIRE_REGISTERED, true);

        self::assertTrue($settings->refusesUnregisteredCodes());
    }
}
