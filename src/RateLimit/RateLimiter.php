<?php

declare(strict_types=1);

namespace Sealcomms\RateLimit;

/**
 * Host rate-limit hook used by the handshake and incident report endpoints (NOTES 2.6).
 */
interface RateLimiter
{
    /**
     * Counts one attempt for $key in a fixed window; false when the limit is exceeded.
     *
     * @throws \Sealcomms\Store\NonceStoreException when the backing store fails
     */
    public function attempt(string $key, int $maxAttempts, int $windowSeconds): bool;
}
