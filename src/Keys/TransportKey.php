<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

use Sealcomms\Encoding\Base64;

/**
 * Long-term X25519 transport key pair.
 */
final class TransportKey
{
    public readonly string $publicKey;
    public readonly string $keyId;

    private function __construct(private readonly string $secretKey)
    {
        $this->publicKey = sodium_crypto_scalarmult_base($secretKey);
        $this->keyId = KeyId::of($this->publicKey);
    }

    public static function fromSecret(string $secretKey): self
    {
        if (strlen($secretKey) !== SODIUM_CRYPTO_BOX_SECRETKEYBYTES) {
            throw new InvalidKeyException('transport key must be 32 bytes');
        }

        return new self($secretKey);
    }

    public static function fromBase64(string $value): self
    {
        $raw = Base64::decodeLength(trim($value), SODIUM_CRYPTO_BOX_SECRETKEYBYTES);
        if ($raw === null) {
            throw new InvalidKeyException('transport key must be standard base64 of 32 bytes');
        }

        return new self($raw);
    }

    public function secretKey(): string
    {
        return $this->secretKey;
    }

    public function publicKeyBase64(): string
    {
        return Base64::encode($this->publicKey);
    }

    public function __debugInfo(): array
    {
        return ['keyId' => $this->keyId];
    }
}
