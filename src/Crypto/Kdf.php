<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use SodiumException;

/**
 * Key derivations of SPEC 6.6, 6.7, 7.7 and 9.2 (keyed BLAKE2b-256 with ASCII labels).
 */
final class Kdf
{
    public static function blake2b(string $key, string $message): string
    {
        return sodium_crypto_generichash($message, $key, 32);
    }

    /**
     * binding = BLAKE2b-256(key = X25519(own_sk, peer_pk), msg = label || c_pk || s_pk).
     *
     * @param bool $serverSide true when $secret is the server's ephemeral key and $peerPublic the client's
     *
     * @throws SealcommsException handshake_invalid
     */
    public static function binding(string $secret, string $peerPublic, bool $serverSide): string
    {
        if (strlen($peerPublic) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES || strlen($secret) !== SODIUM_CRYPTO_BOX_SECRETKEYBYTES) {
            throw SealcommsException::of(ErrorCode::HandshakeInvalid, 'public key length');
        }
        try {
            $shared = sodium_crypto_scalarmult($secret, $peerPublic);
        } catch (SodiumException) {
            throw SealcommsException::of(ErrorCode::HandshakeInvalid, 'low-order point');
        }
        if (hash_equals(str_repeat("\0", 32), $shared)) {
            sodium_memzero($shared);
            throw SealcommsException::of(ErrorCode::HandshakeInvalid, 'low-order point');
        }
        $own = sodium_crypto_scalarmult_base($secret);
        [$client, $server] = $serverSide ? [$peerPublic, $own] : [$own, $peerPublic];
        $binding = self::blake2b($shared, Protocol::LABEL_BINDING . $client . $server);
        sodium_memzero($shared);

        return $binding;
    }

    public static function minuteKey(string $binding, string $minute): string
    {
        return self::blake2b($binding, Protocol::LABEL_MINUTE . $minute);
    }

    public static function fileKey(string $minuteKey, string $prefix): string
    {
        return self::blake2b($minuteKey, Protocol::LABEL_FILE . $prefix);
    }

    public static function handshakeStoreKey(string $transportSecret): string
    {
        return self::blake2b($transportSecret, Protocol::LABEL_HANDSHAKE_STORE);
    }
}
