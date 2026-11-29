<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * Everything the response sealer needs about the request it answers.
 */
final class OpenedRequest
{
    public function __construct(
        public readonly OpenedPayload $payload,
        #[\SensitiveParameter] public readonly string $binding,
        public readonly string $scope,
        public readonly bool $handshakeRoute,
        public readonly ?string $sessionId = null,
        public readonly ?string $userId = null,
        public readonly bool $viaBff = false,
    ) {
    }

    public function rid(): string
    {
        return $this->payload->nonceBase64();
    }

    public function method(): string
    {
        return $this->payload->method();
    }

    public function path(): string
    {
        return $this->payload->path();
    }

    public function segment(): mixed
    {
        return $this->payload->envelope['segment'] ?? null;
    }

    public function __debugInfo(): array
    {
        return ['method' => $this->method(), 'path' => $this->path(), 'sessionId' => $this->sessionId, 'handshakeRoute' => $this->handshakeRoute];
    }
}
