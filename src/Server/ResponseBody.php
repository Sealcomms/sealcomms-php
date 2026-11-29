<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Encoding\Json;

/**
 * Turns a host body into the envelope "data" serialization (SPEC 6.9).
 */
final class ResponseBody
{
    public static function isJson(string $contentType, string $body): bool
    {
        $type = strtolower(trim(explode(';', $contentType)[0]));
        if ($type !== '' && !str_ends_with($type, '/json') && !str_ends_with($type, '+json')) {
            return false;
        }

        return Json::isValid($body);
    }

    /**
     * null for an empty body, the host's JSON (whitespace removed, values untouched) for JSON,
     * a JSON string for any other textual body.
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
