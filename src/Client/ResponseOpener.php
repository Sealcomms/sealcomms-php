<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Encoding\StrictJson;
use Sealcomms\Error\ClientError;
use Sealcomms\Error\ClientException;
use Sealcomms\Protocol;
use Sealcomms\Time\TimeFormat;

/**
 * Client check of a sealed response (SPEC 7.5). Read the host status with OpenedResponse::status().
 */
final class ResponseOpener
{
    /**
     * @param int $now the client's corrected clock
     * @param int $httpStatus wire status; a sealed JSON response is valid only with HTTP 200 (the host status is inside)
     *
     * @throws ClientException response_invalid | response_window | rid_mismatch
     */
    public static function open(string $binding, mixed $payload, int $now, string $requestNonceB64, string $requestMethod, string $requestPath, int $httpStatus): OpenedResponse
    {
        $split = SecretBox::split($payload);
        if ($split === null) {
            throw new ClientException(ClientError::ResponseInvalid, 'encoding');
        }
        [$nonce, $box] = $split;
        foreach ([0, -60, 60] as $delta) {
            $minute = TimeFormat::minute($now + $delta);
            $key = Kdf::minuteKey($binding, $minute, Kdf::RESPONSE);
            $plain = SecretBox::open($box, $nonce, $key);
            if ($plain === null) {
                continue;
            }
            $envelope = StrictJson::decodeObject($plain);
            if (!is_array($envelope) || ($envelope['v'] ?? null) !== Protocol::VERSION) {
                throw new ClientException(ClientError::ResponseInvalid, 'envelope');
            }
            if (($envelope['minute'] ?? null) !== $minute) {
                throw new ClientException(ClientError::ResponseWindow);
            }
            if (($envelope['rid'] ?? null) !== $requestNonceB64) {
                throw new ClientException(ClientError::RidMismatch);
            }
            $status = $envelope['status'] ?? null;
            if (($envelope['method'] ?? null) !== $requestMethod || ($envelope['path'] ?? null) !== $requestPath
                || $httpStatus !== 200 || !is_int($status) || $status < 100 || $status > 599
                || !self::validHeaders($envelope['headers'] ?? null)) {
                throw new ClientException(ClientError::ResponseInvalid, 'binding');
            }

            return new OpenedResponse($envelope, $minute, $key);
        }
        throw new ClientException(ClientError::ResponseInvalid, 'not opened');
    }

    /**
     * An object of lowercase token names to string values.
     */
    public static function validHeaders(mixed $headers): bool
    {
        if (!is_array($headers) || ($headers !== [] && array_is_list($headers))) {
            return false;
        }
        foreach ($headers as $name => $value) {
            if (!is_string($name) || preg_match("/^[a-z0-9!#$%&'*+.^_`|~-]+$/", $name) !== 1 || !is_string($value)) {
                return false;
            }
        }

        return true;
    }
}
