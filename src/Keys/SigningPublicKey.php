<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

use Sealcomms\Encoding\Base64;

final class SigningPublicKey
{
    public readonly string $keyId;

    private function __construct(public readonly string $publicKey)
    {
        $this->keyId = KeyId::of($publicKey);
    }

    public static function fromRaw(string $publicKey): self
    {
        if (strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new InvalidKeyException('signing public key must be 32 bytes');
        }

        return new self($publicKey);
    }

    public static function fromBase64(string $value): self
    {
        $raw = Base64::decodeLength(trim($value), SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
        if ($raw === null) {
            throw new InvalidKeyException('signing public key must be standard base64 of 32 bytes');
        }

        return new self($raw);
    }

    public function base64(): string
    {
        return Base64::encode($this->publicKey);
    }

    public function verify(string $signature, string $message): bool
    {
        return strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
            && sodium_crypto_sign_verify_detached($signature, $message, $this->publicKey);
    }
}
