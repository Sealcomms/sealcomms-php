<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Encoding\Json;

/**
 * Turns a host body into the envelope "data" serialization (SPEC 6.9).
 */
final class ResponseBody
{
    /**
     * application/json or any +json media type.
     */
    public static function isJsonType(string $contentType): bool
    {
        $type = strtolower(trim(explode(';', $contentType)[0]));

        return $type === 'application/json' || str_ends_with($type, '+json');
    }

    /**
     * Valid JSON with a JSON content type, or with no content type at all.
     */
    public static function isJson(string $contentType, string $body): bool
    {
        if (trim($contentType) !== '' && !self::isJsonType($contentType)) {
            return false;
        }

        return Json::isValid($body);
    }

    /**
     * null for an empty body, the host's JSON (whitespace removed, values untouched) for JSON,
     * a JSON string for any other body (including a JSON-typed body that is not valid JSON).
     */
    public static function dataJson(string $contentType, string $body): string
    {
        if ($body === '') {
            return 'null';
        }
        if (self::isJson($contentType, $body)) {
            return Json::minify($body);
        }

        return Json::encodeText($body);
    }
}
