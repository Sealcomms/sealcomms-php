<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Http\Message\ResponseInterface;

/**
 * A 2xx response is a download when it is an attachment or its non-empty body has a non-JSON content type;
 * a JSON-typed response is never a download (SPEC 7.5). Size and name come from metadata (stream size,
 * content-disposition) and the etag from a strong ETag header; without one, StreamDownloadSource hashes the content
 * once. Hosts should return file responses with a strong ETag (storage version id) and a seekable, sized stream, so
 * each segment request reads only its range.
 */
final class DefaultFileResponseInspector implements FileResponseInspector
{
    public function inspect(ResponseInterface $response): ?DownloadSource
    {
        $status = $response->getStatusCode();
        if ($status < 200 || $status > 299) {
            return null;
        }
        if (ResponseBody::isJsonType($response->getHeaderLine('content-type'))) {
            return null;
        }
        $disposition = $response->getHeaderLine('content-disposition');
        $attachment = stripos($disposition, 'attachment') !== false;
        if (!$attachment) {
            $body = $response->getBody();
            if ($body->getSize() === 0) {
                return null;
            }
            // Only a response without a content type is read here, to tell JSON from other content.
            if (trim($response->getHeaderLine('content-type')) === '') {
                $text = self::contents($response);
                if ($text === '' || ResponseBody::isJson('', $text)) {
                    return null;
                }
            } elseif ($body->getSize() === null && self::isEmpty($response)) {
                return null;
            }
        }
        $type = trim(explode(';', $response->getHeaderLine('content-type'))[0]);

        return new StreamDownloadSource(
            $response->getBody(),
            self::filename($disposition),
            $type !== '' ? $type : 'application/octet-stream',
            self::etag($response->getHeaderLine('etag')),
        );
    }

    public static function filename(string $disposition): ?string
    {
        if ($disposition === '') {
            return null;
        }
        if (preg_match("/filename\\*\\s*=\\s*([^']*)'[^']*'([^;]+)/i", $disposition, $m) === 1) {
            $name = rawurldecode(trim($m[2]));
            if (strtolower(trim($m[1])) !== 'utf-8' && function_exists('mb_convert_encoding')) {
                $name = (string) mb_convert_encoding($name, 'UTF-8', 'ISO-8859-1');
            }

            return $name !== '' ? $name : null;
        }
        if (preg_match('/filename\s*=\s*"((?:[^"\\\\]|\\\\.)*)"/i', $disposition, $m) === 1) {
            $name = stripslashes($m[1]);

            return $name !== '' ? $name : null;
        }
        if (preg_match('/filename\s*=\s*([^;\s]+)/i', $disposition, $m) === 1) {
            return $m[1];
        }

        return null;
    }

    /**
     * A strong entity tag of the host response; weak tags (W/) do not identify the bytes and are ignored.
     */
    private static function etag(string $header): ?string
    {
        $header = trim($header);
        if ($header === '' || str_starts_with($header, 'W/')) {
            return null;
        }
        $header = trim($header, '"');

        return $header !== '' ? $header : null;
    }

    private static function isEmpty(ResponseInterface $response): bool
    {
        $body = $response->getBody();
        if (!$body->isSeekable()) {
            return $body->eof();
        }
        $body->rewind();
        $byte = $body->read(1);
        $body->rewind();

        return $byte === '';
    }

    private static function contents(ResponseInterface $response): string
    {
        $body = $response->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
            $text = $body->getContents();
            $body->rewind();

            return $text;
        }

        return (string) $body;
    }
}
