<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * Incident context fields (SPEC 12.1). Never holds keys, tokens, nonces, payloads, query strings or handshake ids.
 */
final class IncidentContext
{
    public function __construct(
        public readonly ?string $ip = null,
        public readonly ?string $method = null,
        public readonly ?string $path = null,
        public readonly ?string $route = null,
        public readonly ?string $sessionId = null,
        public readonly ?string $userId = null,
        public readonly ?string $minute = null,
    ) {
    }

    public function with(?string $sessionId = null, ?string $userId = null, ?string $minute = null): self
    {
        return new self($this->ip, $this->method, $this->path, $this->route, $sessionId ?? $this->sessionId, $userId ?? $this->userId, $minute ?? $this->minute);
    }

    /**
     * @return array<string, string|null>
     */
    public function toArray(?string $reason = null): array
    {
        $out = [
            'ip' => $this->ip,
            'method' => $this->method,
            'path' => $this->path === null ? null : explode('?', $this->path, 2)[0],
            'route' => $this->route,
            'session_id' => $this->sessionId,
            'user_id' => $this->userId,
            'minute' => $this->minute,
        ];
        if ($reason !== null) {
            $out['reason'] = $reason;
        }

        return $out;
    }
}
