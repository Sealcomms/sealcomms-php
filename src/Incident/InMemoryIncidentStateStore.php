<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use Psr\Clock\ClockInterface;
use Sealcomms\Time\SystemClock;

/**
 * Per-instance incident state for tests and long-running workers that share one server object.
 */
final class InMemoryIncidentStateStore implements IncidentStateStore
{
    /** @var array<string, int> */
    private array $keys = [];
    private readonly ClockInterface $clock;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function claim(string $key, int $ttlSeconds): bool
    {
        $now = $this->clock->now()->getTimestamp();
        if (($this->keys[$key] ?? 0) > $now) {
            return false;
        }
        $this->keys[$key] = $now + max(1, $ttlSeconds);

        return true;
    }

    public function release(string $key): bool
    {
        $present = isset($this->keys[$key]);
        unset($this->keys[$key]);

        return $present;
    }
}
