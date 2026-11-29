<?php

declare(strict_types=1);

namespace Sealcomms\RateLimit;

use Psr\Clock\ClockInterface;
use Sealcomms\Store\NonceStore;
use Sealcomms\Time\SystemClock;

/**
 * Fixed-window limiter on the nonce store using only atomic set-if-absent:
 * attempt n of a window claims slot n; when every slot is taken the limit is reached.
 * Shared across instances whenever the store is.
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
        $base = 'sealcomms:rate:' . hash('sha256', $key) . ':' . $window . ':';
        for ($slot = 1; $slot <= $maxAttempts; $slot++) {
            if ($this->store->add($base . $slot, $windowSeconds + 1)) {
                return true;
            }
        }

        return false;
    }
}
