<?php

declare(strict_types=1);

namespace Sealcomms\Encoding;

use JsonException;

/**
 * JSON helpers following the sender serialization rules of SPEC 6.11.
 */
final class Json
{
    public const FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS | JSON_PRESERVE_ZERO_FRACTION;

    public static function encode(mixed $value): string
    {
        return json_encode($value, self::FLAGS | JSON_THROW_ON_ERROR);
    }

    /**
     * Encodes arbitrary text as a JSON string, replacing invalid UTF-8.
     */
    public static function encodeText(string $text): string
    {
        return json_encode($text, self::FLAGS | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    }

    /**
     * Decodes into associative arrays; returns $invalid on malformed input.
     */
    public static function decode(string $json, mixed $invalid = null): mixed
    {
        try {
            return json_decode($json, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (JsonException) {
            return $invalid;
        }
    }

    public static function isValid(string $json): bool
    {
        if (function_exists('json_validate')) {
            return json_validate($json, 512);
        }
        try {
            json_decode($json, false, 512, JSON_THROW_ON_ERROR);

            return true;
        } catch (JsonException) {
            return false;
        }
    }

    /**
     * True when the text is a JSON object (not an array or scalar).
     */
    public static function isObjectText(string $json): bool
    {
        return str_starts_with(ltrim($json, " \t\n\r"), '{');
    }

    /**
     * Removes insignificant whitespace from valid JSON text without re-encoding values,
     * so numbers, empty objects and escapes keep the host's exact serialization.
     */
    public static function minify(string $json): string
    {
        $out = '';
        $length = strlen($json);
        $inString = false;
        for ($i = 0; $i < $length; $i++) {
            $char = $json[$i];
            if ($inString) {
                $out .= $char;
                if ($char === '\\' && $i + 1 < $length) {
                    $out .= $json[++$i];
                } elseif ($char === '"') {
                    $inString = false;
                }
                continue;
            }
            if ($char === ' ' || $char === "\t" || $char === "\n" || $char === "\r") {
                continue;
            }
            if ($char === '"') {
                $inString = true;
            }
            $out .= $char;
        }

        return $out;
    }
}
