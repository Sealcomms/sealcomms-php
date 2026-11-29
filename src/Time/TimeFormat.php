<?php

declare(strict_types=1);

namespace Sealcomms\Time;

use DateTimeImmutable;
use DateTimeZone;

/**
 * TIME(t) = YYYY-MM-DDTHH:MM:SSZ and MINUTE(t) (SPEC 1, 6.7).
 */
final class TimeFormat
{
    public static function format(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    /**
     * Strict parser: anything other than the exact 20-character form is rejected.
     */
    public static function parse(mixed $value): ?int
    {
        if (!is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $value) !== 1) {
            return null;
        }
        $date = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $value, new DateTimeZone('UTC'));
        if ($date === false || self::format($date->getTimestamp()) !== $value) {
            return null;
        }

        return $date->getTimestamp();
    }

    public static function minute(int $timestamp): string
    {
        return (string) intdiv($timestamp, 60);
    }
}
