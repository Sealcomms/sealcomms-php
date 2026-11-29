<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Keys\TransportKey;
use Sealcomms\Protocol;

/**
 * Handshake secrets at rest: base64(nonce24 || secretbox(s_sk, nonce24, K_hs)),
 * K_hs = BLAKE2b-256(key = transport_secret, msg = "sealcomms-v1/handshake-store") (SPEC 7.7).
 */
final class HandshakeStore
{
    public static function storeKey(string $id): string
    {
        return 'sealcomms:handshake:' . hash('sha256', $id);
    }

    public static function scope(string $id): string
    {
        return 'h:' . substr(hash('sha256', $id), 0, 32);
    }

    public static function encrypt(TransportKey $transport, #[\SensitiveParameter] string $secret): string
    {
        $key = Kdf::handshakeStoreKey($transport->secretKey());
        $nonce = random_bytes(Protocol::NONCE_BYTES);
        $value = Base64::encode($nonce . sodium_crypto_secretbox($secret, $nonce, $key));
        sodium_memzero($key);

        return $value;
    }

    public static function decrypt(TransportKey $transport, string $value): ?string
    {
        $raw = Base64::decode($value);
        if ($raw === null || strlen($raw) !== Protocol::NONCE_BYTES + Protocol::MAC_BYTES + SODIUM_CRYPTO_BOX_SECRETKEYBYTES) {
            return null;
        }
        $key = Kdf::handshakeStoreKey($transport->secretKey());
        $plain = sodium_crypto_secretbox_open(substr($raw, Protocol::NONCE_BYTES), substr($raw, 0, Protocol::NONCE_BYTES), $key);
        sodium_memzero($key);

        return $plain === false ? null : $plain;
    }
}
