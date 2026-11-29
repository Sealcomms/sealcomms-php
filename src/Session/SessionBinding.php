<?php

declare(strict_types=1);

namespace Sealcomms\Session;

use Psr\Http\Message\ServerRequestInterface;

/**
 * How the host associates the binding key with an authenticated session (SPEC 7.7, NOTES 2.2).
 *
 * Implementations store the binding encrypted at rest, together with the BFF client of the login, and treat a binding
 * that cannot be decrypted, an expired or revoked session, or a record stored without the BFF client field (older
 * versions) as absent (resolve returns null).
 */
interface SessionBinding
{
    /**
     * The session of the request, its 32-byte binding key and its BFF client, or null for no session / no usable binding.
     */
    public function resolve(ServerRequestInterface $request): ?ResolvedSession;

    /**
     * Called by the host after a successful handshake-route action that created the session (login).
     *
     * @param string|null $bffClient the verified BFF client of the login request (request attribute
     *                               Attributes::BFF_CLIENT), or null for a direct login
     */
    public function attach(string $sessionId, #[\SensitiveParameter] string $binding, ?string $bffClient): void;

    /**
     * After host authentication: true when the session the host finally used is $sessionId (SPEC 7.7).
     * A false answer refuses the request with 401 missing_key before the action runs.
     */
    public function confirm(ServerRequestInterface $request, string $sessionId): bool;

    /**
     * Logout or revocation: the binding is deleted together with the session.
     */
    public function detach(string $sessionId): void;
}
