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

    public static function detailsMessage(string $state, string $keyId, string $publicKeyB64, string $signedAt, string $audience, string $params, string $exclusions): string
    {
        return Protocol::VERSION . "\ndetails\n" . $state . "\n" . $keyId . "\n" . $publicKeyB64 . "\n" . $signedAt . "\n" . $audience
            . "\n" . $params . "\n" . $exclusions;
    }

    public const PARAM_ORDER = ['block_size', 'segment_size', 'parallel_segments', 'window_minutes', 'nonce_bytes', 'replay_ttl'];

    /**
     * "block_size=B;segment_size=S;..." of the six positive integer params, or null when any is missing or invalid.
     */
    public static function paramsString(mixed $params): ?string
    {
        if (!is_array($params)) {
            return null;
        }
        $parts = [];
        foreach (self::PARAM_ORDER as $name) {
            $value = $params[$name] ?? null;
            if (!is_int($value) || $value < 1) {
                return null;
            }
            $parts[] = $name . '=' . $value;
        }

        return implode(';', $parts);
    }

    /**
     * hex(SHA-256(join("\n", sort_bytes(dedupe(list)))))[0..32], or null when not a list of strings.
     */
    public static function exclusionsDigest(mixed $list): ?string
    {
        if (!is_array($list) || !array_is_list($list)) {
            return null;
        }
        foreach ($list as $item) {
            if (!is_string($item)) {
                return null;
            }
        }
        $list = array_values(array_unique($list));
        sort($list, SORT_STRING);

        return substr(hash('sha256', implode("\n", $list)), 0, 32);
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
