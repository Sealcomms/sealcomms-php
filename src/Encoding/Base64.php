<?php

declare(strict_types=1);

namespace Sealcomms\Encoding;

/**
 * RFC 4648 encodings with strict, canonical-only decoding (SPEC 6.1).
 */
final class Base64
{
    public static function encode(string $raw): string
    {
        return base64_encode($raw);
    }

    /**
     * Returns null for anything that is not the canonical standard base64 form of some bytes.
     */
    public static function decode(mixed $value): ?string
    {
        if (!is_string($value)) {
            return null;
        }
        if ($value === '') {
            return '';
        }
        if (strlen($value) % 4 !== 0 || preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $value) !== 1) {
            return null;
        }
        $raw = base64_decode($value, true);
        if ($raw === false || base64_encode($raw) !== $value) {
            return null;
        }

        return $raw;
    }

    /**
     * Decodes and requires an exact length; null otherwise.
     */
    public static function decodeLength(mixed $value, int $length): ?string
    {
        $raw = self::decode($value);

        return $raw !== null && strlen($raw) === $length ? $raw : null;
    }

    public static function urlEncode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
