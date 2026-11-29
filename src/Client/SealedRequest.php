<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Encoding\Base64;
use Sealcomms\Envelope\RequestEnvelope;

final class SealedRequest
{
    public function __construct(
        public readonly string $payload,
        public readonly string $nonce,
        public readonly string $minute,
        public readonly string $minuteKey,
        public readonly RequestEnvelope $envelope,
    ) {
    }

    public function nonceBase64(): string
    {
        return Base64::encode($this->nonce);
    }
}
