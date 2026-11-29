<?php

declare(strict_types=1);

namespace Sealcomms\RateLimit;

use Psr\Clock\ClockInterface;
use Sealcomms\Store\NonceStore;
use Sealcomms\Time\SystemClock;

/**
 * Fixed-window limiter on an atomic counter of the nonce store; shared across instances whenever the store is.
 */
final class NonceStoreRateLimiter implements RateLimiter
{
    private readonly ClockInterface $clock;

    public function __construct(private readonly NonceStore $store, ?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function attempt(string $key, int $maxAttempts, int $windowSeconds): bool
    {
        $windowSeconds = max(1, $windowSeconds);
        $window = intdiv($this->clock->now()->getTimestamp(), $windowSeconds);

        return $this->store->increment('sealcomms:rate:' . hash('sha256', $key) . ':' . $window, 1, $windowSeconds + 1) <= $maxAttempts;
    }
}
