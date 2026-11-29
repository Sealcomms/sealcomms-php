<?php

declare(strict_types=1);

namespace Sealcomms\Session;

use Psr\Http\Message\ServerRequestInterface;

/**
 * How the host associates the binding key with an authenticated session (SPEC 7.7, NOTES 2.2).
 *
 * Implementations store the binding encrypted at rest and treat a binding that cannot be decrypted,
 * an expired or a revoked session as absent (resolve returns null).
 */
interface SessionBinding
{
    /**
     * The session of the request and its 32-byte binding key, or null for no session / no usable binding.
     */
    public function resolve(ServerRequestInterface $request): ?ResolvedSession;

    /**
     * Called by the host after a successful handshake-route action that created the session (login).
     */
    public function attach(string $sessionId, #[\SensitiveParameter] string $binding): void;

    /**
     * Logout or revocation: the binding is deleted together with the session.
     */
    public function detach(string $sessionId): void;
}
