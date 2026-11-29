<?php

declare(strict_types=1);

namespace Sealcomms\RateLimit;

use Psr\Clock\ClockInterface;
use Sealcomms\Time\SystemClock;

/**
 * Per-process fixed-window limiter.
 */
final class InMemoryRateLimiter implements RateLimiter
{
    /** @var array<string, int> */
    private array $hits = [];
    private readonly ClockInterface $clock;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function attempt(string $key, int $maxAttempts, int $windowSeconds): bool
    {
        $window = intdiv($this->clock->now()->getTimestamp(), max(1, $windowSeconds));
        $slot = $key . '|' . $window;
        foreach (array_keys($this->hits) as $existing) {
            if (str_starts_with($existing, $key . '|') && $existing !== $slot) {
                unset($this->hits[$existing]);
            }
        }
        $this->hits[$slot] = ($this->hits[$slot] ?? 0) + 1;

        return $this->hits[$slot] <= $maxAttempts;
    }
}
