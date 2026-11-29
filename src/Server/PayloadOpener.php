<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Crypto\Kdf;
use Sealcomms\Crypto\SecretBox;
use Sealcomms\Encoding\StrictJson;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use Sealcomms\Time\TimeFormat;

/**
 * Payload opening with the ±1 minute window and the diagnostic skew probe (SPEC 7.2.2).
 */
final class PayloadOpener
{
    /**
     * @throws SealcommsException invalid_payload | window_expired
     */
    public static function open(string $binding, mixed $payload, int $now, int $skewProbeMinutes = 10): OpenedPayload
    {
        $split = SecretBox::split($payload);
        if ($split === null) {
            throw SealcommsException::of(ErrorCode::InvalidPayload, 'encoding');
        }
        [$nonce, $box] = $split;
        foreach ([0, -60, 60] as $delta) {
            $minute = TimeFormat::minute($now + $delta);
            $key = Kdf::minuteKey($binding, $minute, Kdf::REQUEST);
            $plain = SecretBox::open($box, $nonce, $key);
            if ($plain === null) {
                sodium_memzero($key);
                continue;
            }
            $envelope = StrictJson::decodeObject($plain);
            if (!is_array($envelope) || ($envelope['v'] ?? null) !== Protocol::VERSION) {
                throw SealcommsException::of(ErrorCode::InvalidPayload, 'envelope');
            }
            if (($envelope['minute'] ?? null) !== $minute) {
                throw SealcommsException::of(ErrorCode::WindowExpired, 'minute field');
            }
            if (!is_string($envelope['method'] ?? null) || !is_string($envelope['path'] ?? null) || !is_string($envelope['query'] ?? null)) {
                throw SealcommsException::of(ErrorCode::InvalidPayload, 'route fields');
            }

            return new OpenedPayload($envelope, $nonce, $minute, $key);
        }
        for ($offset = -$skewProbeMinutes; $offset <= $skewProbeMinutes; $offset++) {
            if (abs($offset) <= 1) {
                continue;
            }
            $key = Kdf::minuteKey($binding, TimeFormat::minute($now + 60 * $offset), Kdf::REQUEST);
            $opened = SecretBox::open($box, $nonce, $key) !== null;
            sodium_memzero($key);
            if ($opened) {
                throw SealcommsException::of(ErrorCode::WindowExpired, 'outside window');
            }
        }
        throw SealcommsException::of(ErrorCode::InvalidPayload, 'not opened');
    }
}
