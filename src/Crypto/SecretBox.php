<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Encoding\Base64;
use Sealcomms\Protocol;

/**
 * payload = base64(nonce || XSalsa20-Poly1305(plaintext, nonce, key)) (SPEC 6.8, 6.9).
 */
final class SecretBox
{
    public static function seal(string $plaintext, string $key, ?string $nonce = null): string
    {
        $nonce ??= random_bytes(Protocol::NONCE_BYTES);

        return Base64::encode($nonce . sodium_crypto_secretbox($plaintext, $nonce, $key));
    }

    /**
     * Splits a payload into nonce and box; null when not canonical base64 or shorter than 40 bytes.
     *
     * @return array{0: string, 1: string}|null
     */
    public static function split(mixed $payload): ?array
    {
        $raw = Base64::decode($payload);
        if ($raw === null || strlen($raw) < Protocol::MIN_PAYLOAD_BYTES) {
            return null;
        }

        return [substr($raw, 0, Protocol::NONCE_BYTES), substr($raw, Protocol::NONCE_BYTES)];
    }

    public static function open(string $box, string $nonce, string $key): ?string
    {
        $plain = sodium_crypto_secretbox_open($box, $nonce, $key);

        return $plain === false ? null : $plain;
    }
}
