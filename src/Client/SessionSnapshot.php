<?php

declare(strict_types=1);

namespace Sealcomms\Client;

/**
 * Session snapshot {state, key_id} (SPEC 8.6). The signing key is never part of it.
 */
final class SessionSnapshot
{
    public function __construct(public readonly string $state, public readonly string $keyId = '')
    {
    }

    /**
     * A state change is secure <-> plain, or a different transport key id in secure.
     * Unavailable outcomes (including a verified misconfigured answer) never change the state.
     */
    public function isStateChange(string $outcome, ?string $keyId): bool
    {
        if ($outcome !== DetailsDecision::SECURE && $outcome !== DetailsDecision::PLAIN) {
            return false;
        }

        return $outcome !== $this->state || ($outcome === DetailsDecision::SECURE && $keyId !== $this->keyId);
    }

    public function endsSession(DetailsDecision $decision): bool
    {
        return $this->isStateChange($decision->outcome, $decision->keyId);
    }
}
