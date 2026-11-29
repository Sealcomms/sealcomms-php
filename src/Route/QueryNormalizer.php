<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * normalize_query of SPEC 7.3.
 */
final class QueryNormalizer
{
    /**
     * @return list<array{0: string, 1: string}>
     */
    public static function normalize(string $query): array
    {
        $pairs = [];
        foreach (explode('&', $query) as $part) {
            if ($part === '') {
                continue;
            }
            $split = explode('=', $part, 2);
            $pairs[] = [self::decode($split[0]), self::decode($split[1] ?? '')];
        }
        // Stable sort by name only: values of one name keep their order (usort is stable since PHP 8.0).
        usort($pairs, static fn (array $a, array $b): int => strcmp($a[0], $b[0]));

        return $pairs;
    }

    public static function equals(string $a, string $b): bool
    {
        return self::normalize($a) === self::normalize($b);
    }

    private static function decode(string $value): string
    {
        $value = str_replace('+', ' ', $value);

        return (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static fn (array $m): string => chr((int) hexdec($m[1])), $value);
    }
}
