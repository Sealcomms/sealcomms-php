<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Envelope\DownloadDescriptor;

final class OpenedResponse
{
    /**
     * @param array<string, mixed> $envelope
     */
    public function __construct(
        public readonly array $envelope,
        public readonly string $minute,
        public readonly string $minuteKey,
    ) {
    }

    public function data(): mixed
    {
        return $this->envelope['data'] ?? null;
    }

    public function file(): ?DownloadDescriptor
    {
        return isset($this->envelope['file']) ? DownloadDescriptor::fromArray($this->envelope['file']) : null;
    }
}
