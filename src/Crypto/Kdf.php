<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use SodiumException;

/**
 * Key derivations of SPEC 6.6, 6.7, 7.7 and 9.2 (keyed BLAKE2b-256 with ASCII labels).
 *
 * File keys derive from the minute key of the carrying envelope, so uploads use request keys and downloads response keys.
 */
final class Kdf
{
    /** Browser-to-API payloads: requests and upload file keys. */
    public const REQUEST = 'req';

    /** API-to-browser payloads: responses, download descriptors and download file keys. */
    public const RESPONSE = 'res';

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

    /**
     * minute_key(dir, t) = BLAKE2b-256(key = binding, msg = "sealcomms-v1/minute/" || dir || "/" || MINUTE(t)) (SPEC 6.7).
     *
     * @param string $direction self::REQUEST or self::RESPONSE
     */
    public static function minuteKey(string $binding, string $minute, string $direction): string
    {
        if ($direction !== self::REQUEST && $direction !== self::RESPONSE) {
            throw new \InvalidArgumentException('direction must be "req" or "res"');
        }

        return self::blake2b($binding, Protocol::LABEL_MINUTE . $direction . '/' . $minute);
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
