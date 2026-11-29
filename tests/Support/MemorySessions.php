<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Session\ResolvedSession;
use Sealcomms\Session\SessionBinding;

/**
 * Bearer token = session id; bindings kept in memory (a real adapter encrypts them at rest).
 */
final class MemorySessions implements SessionBinding
{
    /** @var array<string, string> */
    public array $bindings = [];

    /** @var array<string, string|null> */
    public array $clients = [];

    /** Session id the host authentication "used"; null confirms whatever was resolved. */
    public ?string $hostSession = null;

    public function resolve(ServerRequestInterface $request): ?ResolvedSession
    {
        if (preg_match('/^Bearer\s+(\S+)$/', $request->getHeaderLine('authorization'), $m) !== 1) {
            return null;
        }
        $binding = $this->bindings[$m[1]] ?? null;

        return $binding === null ? null : new ResolvedSession($m[1], $binding, 'user-' . $m[1], $this->clients[$m[1]] ?? null);
    }

    public function attach(string $sessionId, string $binding, ?string $bffClient): void
    {
        $this->bindings[$sessionId] = $binding;
        $this->clients[$sessionId] = $bffClient;
    }

    public function confirm(ServerRequestInterface $request, string $sessionId): bool
    {
        return $this->hostSession === null || $this->hostSession === $sessionId;
    }

    public function detach(string $sessionId): void
    {
        unset($this->bindings[$sessionId], $this->clients[$sessionId]);
    }
}
