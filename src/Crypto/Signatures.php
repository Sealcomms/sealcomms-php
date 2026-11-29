<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Encoding\Base64;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Keys\SigningPublicKey;
use Sealcomms\Protocol;

/**
 * Signed messages of SPEC 6.4 (handshake) and 6.5 (details statement).
 */
final class Signatures
{
    public static function handshakeMessage(string $id, string $publicKeyB64, string $expiresAt, string $audience): string
    {
        return Protocol::VERSION . "\nhandshake\n" . $id . "\n" . $publicKeyB64 . "\n" . $expiresAt . "\n" . $audience;
    }

    public static function detailsMessage(string $state, string $keyId, string $publicKeyB64, string $signedAt, string $audience): string
    {
        return Protocol::VERSION . "\ndetails\n" . $state . "\n" . $keyId . "\n" . $publicKeyB64 . "\n" . $signedAt . "\n" . $audience;
    }

    public static function sign(SigningKey $key, string $message): string
    {
        return Base64::encode($key->sign($message));
    }

    /**
     * Returns the first key that verifies the signature, or null.
     *
     * @param iterable<SigningPublicKey> $keys
     */
    public static function findSigner(string $message, mixed $signatureB64, iterable $keys): ?SigningPublicKey
    {
        $signature = Base64::decodeLength($signatureB64, SODIUM_CRYPTO_SIGN_BYTES);
        if ($signature === null) {
            return null;
        }
        foreach ($keys as $key) {
            if ($key->verify($signature, $message)) {
                return $key;
            }
        }

        return null;
    }
}
