<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Tests\Support\Vectors;
use Sealcomms\Time\TimeFormat;

final class MinuteTest extends TestCase
{
    public function testMinuteIdsAndKeys(): void
    {
        $v = Vectors::load('minute.json');
        self::assertNotEmpty($v['cases']);
        foreach ($v['cases'] as $c) {
            self::assertSame($c['minute'], TimeFormat::minute($c['timestamp']));
            self::assertSame($c['time'], TimeFormat::format($c['timestamp']));
            self::assertSame($c['timestamp'], TimeFormat::parse($c['time']));
            self::assertSame($c['request_minute_key_hex'], bin2hex(Kdf::minuteKey(hex2bin($v['binding_hex']), $c['minute'], Kdf::REQUEST)));
            self::assertSame($c['response_minute_key_hex'], bin2hex(Kdf::minuteKey(hex2bin($v['binding_hex']), $c['minute'], Kdf::RESPONSE)));
            self::assertNotSame($c['request_minute_key_hex'], $c['response_minute_key_hex']);
        }
    }

    public function testTimeParserIsStrict(): void
    {
        self::assertNull(TimeFormat::parse('2026-11-29T12:34:56.000Z'));
        self::assertNull(TimeFormat::parse('2026-11-29 12:34:56Z'));
        self::assertNull(TimeFormat::parse('2026-02-30T12:34:56Z'));
        self::assertNull(TimeFormat::parse('2026-11-29T12:34:56+00:00'));
        self::assertNull(TimeFormat::parse(1795955696));
    }
}
