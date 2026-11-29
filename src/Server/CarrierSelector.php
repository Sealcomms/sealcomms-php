<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Encoding\Json;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;

/**
 * Carrier selection of SPEC 7.2.1.
 */
final class CarrierSelector
{
    private const BODYLESS = ['GET', 'HEAD', 'DELETE'];

    /**
     * @param mixed $json the decoded JSON body when the content type is JSON (read once by the caller)
     *
     * @throws SealcommsException plain_body | missing_proof
     */
    public static function select(ServerRequestInterface $request, mixed $json, bool $handshakeRoute): Carrier
    {
        $method = strtoupper($request->getMethod());
        $type = self::mediaType($request->getHeaderLine('content-type'));
        $isJson = self::isJsonType($type);
        $isMultipart = $type === 'multipart/form-data';
        $isForm = $type === 'application/x-www-form-urlencoded';
        $hasBody = self::hasBody($request, $isMultipart);

        if ($isJson && is_array($json) && !array_is_list($json) && is_string($json['request'] ?? null)) {
            return new Carrier(Carrier::JSON, $json['request'], true);
        }
        if ($handshakeRoute) {
            throw SealcommsException::of($hasBody || $request->hasHeader(Protocol::HEADER_PROOF) ? ErrorCode::PlainBody : ErrorCode::MissingProof, 'handshake route carrier');
        }
        if ($isMultipart) {
            $fields = $request->getParsedBody();
            if (is_array($fields) && is_string($fields['request'] ?? null)) {
                return new Carrier(Carrier::MULTIPART, $fields['request'], true);
            }
            throw SealcommsException::of(ErrorCode::PlainBody, 'multipart without request');
        }
        if (($isJson || $isForm) && $hasBody) {
            throw SealcommsException::of(ErrorCode::PlainBody, 'structured body');
        }
        if ($request->hasHeader(Protocol::HEADER_PROOF)) {
            return new Carrier(Carrier::PROOF, $request->getHeaderLine(Protocol::HEADER_PROOF), $hasBody);
        }
        if (!in_array($method, self::BODYLESS, true) && ($isJson || $isForm)) {
            throw SealcommsException::of(ErrorCode::PlainBody, 'structured body');
        }

        throw SealcommsException::of(ErrorCode::MissingProof);
    }

    /**
     * Decodes the JSON body once, or returns null when the content type is not JSON.
     */
    public static function readJson(ServerRequestInterface $request): mixed
    {
        if (!self::isJsonType(self::mediaType($request->getHeaderLine('content-type')))) {
            return null;
        }
        $parsed = $request->getParsedBody();
        if (is_array($parsed) && $parsed !== []) {
            return $parsed;
        }
        $body = $request->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
        }
        $text = $body->getContents();
        if ($body->isSeekable()) {
            $body->rewind();
        }

        return $text === '' ? null : Json::decode($text);
    }

    public static function mediaType(string $contentType): string
    {
        return strtolower(trim(explode(';', $contentType)[0]));
    }

    public static function isJsonType(string $type): bool
    {
        return $type === 'application/json' || str_ends_with($type, '+json');
    }

    private static function hasBody(ServerRequestInterface $request, bool $multipart): bool
    {
        if ($multipart) {
            return $request->getParsedBody() || $request->getUploadedFiles();
        }
        $body = $request->getBody();
        $size = $body->getSize();
        if ($size !== null) {
            return $size > 0;
        }
        if (!$body->isSeekable()) {
            return !$body->eof();
        }
        $body->rewind();
        $byte = $body->read(1);
        $body->rewind();

        return $byte !== '';
    }
}
