<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

use Sealcomms\Encoding\Base64;

/**
 * Key generation helpers (SPEC 4.1). They return values for printing; nothing is stored.
 */
final class KeyGenerator
{
    /**
     * @return array{secret: string, public_key: string, key_id: string, env: string}
     */
    public static function transportKey(): array
    {
        $pair = sodium_crypto_box_keypair();
        $secret = sodium_crypto_box_secretkey($pair);
        $public = sodium_crypto_box_publickey($pair);
        $result = [
            'secret' => Base64::encode($secret),
            'public_key' => Base64::encode($public),
            'key_id' => KeyId::of($public),
            'env' => 'SEALCOMMS_TRANSPORT_KEY',
        ];
        sodium_memzero($pair);
        sodium_memzero($secret);

        return $result;
    }

    /**
     * @return array{secret: string, public_key: string, key_id: string, env: string}
     */
    public static function signingKey(string $env = 'SEALCOMMS_SIGNING_KEY'): array
    {
        $pair = sodium_crypto_sign_keypair();
        $secret = sodium_crypto_sign_secretkey($pair);
        $public = sodium_crypto_sign_publickey($pair);
        $result = [
            'secret' => Base64::encode($secret),
            'public_key' => Base64::encode($public),
            'key_id' => KeyId::of($public),
            'env' => $env,
        ];
        sodium_memzero($pair);
        sodium_memzero($secret);

        return $result;
    }

    /**
     * A BFF secret: base64url of 32 random bytes (43 characters).
     */
    public static function bffSecret(): string
    {
        return Base64::urlEncode(random_bytes(32));
    }

    /**
     * Environment variable name for a BFF client's secret: SEALCOMMS_BFF_SECRET_<ID>.
     */
    public static function bffSecretVariable(string $clientId): string
    {
        return 'SEALCOMMS_BFF_SECRET_' . strtoupper(str_replace('-', '_', $clientId));
    }
}
