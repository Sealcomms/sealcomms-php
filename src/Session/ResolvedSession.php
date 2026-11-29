<?php

declare(strict_types=1);

namespace Sealcomms\Session;

final class ResolvedSession
{
    public function __construct(
        public readonly string $sessionId,
        #[\SensitiveParameter] public readonly string $binding,
        public readonly ?string $userId = null,
    ) {
    }

    public function __debugInfo(): array
    {
        return ['sessionId' => $this->sessionId, 'userId' => $this->userId];
    }
}
