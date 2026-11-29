<?php

declare(strict_types=1);

namespace Sealcomms\Client;

final class HandshakeVerification
{
    public const OK = 'ok';
    public const UNVERIFIED = 'unverified';
    public const INVALID = 'invalid';

    private function __construct(public readonly string $result, public readonly ?string $signingKeyId = null)
    {
    }

    public static function ok(string $signingKeyId): self
    {
        return new self(self::OK, $signingKeyId);
    }

    public static function unverified(): self
    {
        return new self(self::UNVERIFIED);
    }

    public static function invalid(): self
    {
        return new self(self::INVALID);
    }

    /**
     * Usable for a login: verified, or unverified in explicit dev mode only (SPEC 8.4).
     */
    public function acceptable(bool $devMode): bool
    {
        return $this->result === self::OK || ($this->result === self::UNVERIFIED && $devMode);
    }

    /**
     * @return array{result: string, signing_key_id?: string}
     */
    public function toArray(): array
    {
        return $this->signingKeyId === null ? ['result' => $this->result] : ['result' => $this->result, 'signing_key_id' => $this->signingKeyId];
    }
}
