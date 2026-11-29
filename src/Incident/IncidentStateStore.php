<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

/**
 * Shared state of incidents across requests and processes: open state incidents and throttles.
 *
 * Must not depend on the nonce store being reachable (SPEC 12.3): the default is FileIncidentStateStore.
 * Implementations may throw any exception; the emitter then emits the event unthrottled (fail open for notification).
 */
interface IncidentStateStore
{
    /**
     * Sets $key for $ttlSeconds; true when it was absent or expired (this caller claimed it).
     */
    public function claim(string $key, int $ttlSeconds): bool;

    /**
     * Removes $key; true when it was present.
     */
    public function release(string $key): bool;
}
