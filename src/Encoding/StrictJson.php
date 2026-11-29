<?php

declare(strict_types=1);

namespace Sealcomms\Encoding;

/**
 * Strict receive rules of SPEC 6.11: valid UTF-8, exactly one JSON value, no duplicate key anywhere,
 * no lone surrogate escape, at most 500 levels of nesting. Transport integers are checked with isTransportInt().
 */
final class StrictJson
{
    public const MAX_SAFE_INT = 9007199254740991;

    /** Maximum nesting of objects and arrays; the top-level value counts as 1 (SPEC 6.11). */
    public const MAX_DEPTH = 500;

    /**
     * @return array{0: bool, 1: mixed} [valid, decoded value with associative arrays]
     */
    public static function decode(string $text): array
    {
        if (preg_match('//u', $text) !== 1) {
            return [false, null];
        }
        try {
            // json_decode already rejects trailing data and unpaired surrogate escapes.
            $value = json_decode($text, true, 1024, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            return [false, null];
        }
        $i = 0;
        if (!self::scan($text, $i, 1)) {
            return [false, null];
        }

        return [true, $value];
    }

    /**
     * A JSON object decoded strictly, or null.
     *
     * @return array<string, mixed>|null
     */
    public static function decodeObject(string $text): ?array
    {
        if (!Json::isObjectText($text)) {
            return null;
        }
        [$ok, $value] = self::decode($text);

        return $ok && is_array($value) ? $value : null;
    }

    public static function isTransportInt(mixed $value): bool
    {
        return is_int($value) && $value >= -self::MAX_SAFE_INT && $value <= self::MAX_SAFE_INT;
    }

    /**
     * Duplicate-key scan over text that json_decode already accepted.
     */
    private static function scan(string $t, int &$i, int $depth): bool
    {
        self::ws($t, $i);
        $c = $t[$i] ?? '';
        if (($c === '{' || $c === '[') && $depth > self::MAX_DEPTH) {
            return false;
        }
        if ($c === '{') {
            $i++;
            $keys = [];
            self::ws($t, $i);
            if (($t[$i] ?? '') === '}') {
                $i++;

                return true;
            }
            while (true) {
                self::ws($t, $i);
                $key = self::string($t, $i);
                if (isset($keys[$key])) {
                    return false;
                }
                $keys[$key] = true;
                self::ws($t, $i);
                $i++;
                if (!self::scan($t, $i, $depth + 1)) {
                    return false;
                }
                self::ws($t, $i);
                if (($t[$i++] ?? '') === '}') {
                    return true;
                }
            }
        }
        if ($c === '[') {
            $i++;
            self::ws($t, $i);
            if (($t[$i] ?? '') === ']') {
                $i++;

                return true;
            }
            while (true) {
                if (!self::scan($t, $i, $depth + 1)) {
                    return false;
                }
                self::ws($t, $i);
                if (($t[$i++] ?? '') === ']') {
                    return true;
                }
            }
        }
        if ($c === '"') {
            self::string($t, $i);

            return true;
        }
        $length = strlen($t);
        while ($i < $length && strpos(",]} \t\r\n", $t[$i]) === false) {
            $i++;
        }

        return true;
    }

    private static function ws(string $t, int &$i): void
    {
        $length = strlen($t);
        while ($i < $length && ($t[$i] === ' ' || $t[$i] === "\t" || $t[$i] === "\r" || $t[$i] === "\n")) {
            $i++;
        }
    }

    private static function string(string $t, int &$i): string
    {
        $start = $i++;
        $length = strlen($t);
        while ($i < $length && $t[$i] !== '"') {
            $i += $t[$i] === '\\' ? 2 : 1;
        }
        $i++;

        return (string) json_decode(substr($t, $start, $i - $start));
    }
}
