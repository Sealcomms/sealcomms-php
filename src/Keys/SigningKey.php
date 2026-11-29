<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

use Sealcomms\Encoding\Base64;

/**
 * Ed25519 signing key in libsodium layout seed[32] || public[32], checked for consistency (SPEC 4.1).
 */
final class SigningKey
{
    public readonly SigningPublicKey $public;

    private function __construct(private readonly string $secretKey)
    {
        $this->public = SigningPublicKey::fromRaw(substr($secretKey, 32));
    }

    public static function fromSecret(string $secretKey): self
    {
        if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidKeyException('signing key must be 64 bytes');
        }
        $pair = sodium_crypto_sign_seed_keypair(substr($secretKey, 0, 32));
        if (!hash_equals(sodium_crypto_sign_publickey($pair), substr($secretKey, 32))) {
            throw new InvalidKeyException('signing key public half does not match its seed');
        }

        return new self($secretKey);
    }

    public static function fromBase64(string $value): self
    {
        $raw = Base64::decodeLength(trim($value), SODIUM_CRYPTO_SIGN_SECRETKEYBYTES);
        if ($raw === null) {
            throw new InvalidKeyException('signing key must be standard base64 of 64 bytes');
        }

        return self::fromSecret($raw);
    }

    public static function fromSeed(string $seed): self
    {
        return new self(sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed)));
    }

    public function keyId(): string
    {
        return $this->public->keyId;
    }

    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secretKey);
    }

    public function secretKey(): string
    {
        return $this->secretKey;
    }

    public function __debugInfo(): array
    {
        return ['keyId' => $this->public->keyId];
    }
}
