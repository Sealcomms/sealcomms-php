<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Encoding\Base64;

/**
 * Result of opening a sealed request payload (SPEC 7.2.2).
 */
final class OpenedPayload
{
    /**
     * @param array<string, mixed> $envelope
     */
    public function __construct(
        public readonly array $envelope,
        public readonly string $nonce,
        public readonly string $minute,
        public readonly string $minuteKey,
    ) {
    }

    public function nonceBase64(): string
    {
        return Base64::encode($this->nonce);
    }

    public function method(): string
    {
        return $this->envelope['method'];
    }

    public function path(): string
    {
        return $this->envelope['path'];
    }

    public function query(): string
    {
        return $this->envelope['query'];
    }

    public function data(): mixed
    {
        return $this->envelope['data'] ?? null;
    }

    public function __debugInfo(): array
    {
        return ['minute' => $this->minute];
    }
}
