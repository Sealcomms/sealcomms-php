<?php

declare(strict_types=1);

namespace Sealcomms\Store;

use Psr\Clock\ClockInterface;
use Sealcomms\Time\SystemClock;

/**
 * Per-process store for tests and single-instance development. Not shared.
 */
final class InMemoryNonceStore implements NonceStore
{
    /** @var array<string, array{value: string, expires: int}> */
    private array $items = [];
    private readonly ClockInterface $clock;
    private bool $failing = false;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function add(string $key, int $ttlSeconds): bool
    {
        $this->guard();
        if ($this->live($key)) {
            return false;
        }
        $this->items[$key] = ['value' => '1', 'expires' => $this->now() + $ttlSeconds];

        return true;
    }

    public function put(string $key, string $value, int $ttlSeconds): void
    {
        $this->guard();
        $this->items[$key] = ['value' => $value, 'expires' => $this->now() + $ttlSeconds];
    }

    public function take(string $key): ?string
    {
        $this->guard();
        if (!$this->live($key)) {
            return null;
        }
        $value = $this->items[$key]['value'];
        unset($this->items[$key]);

        return $value;
    }

    public function increment(string $key, int $delta, int $ttlSeconds): int
    {
        $this->guard();
        if (!$this->live($key)) {
            $this->items[$key] = ['value' => '0', 'expires' => $this->now() + $ttlSeconds];
        }
        $this->items[$key]['value'] = (string) ((int) $this->items[$key]['value'] + $delta);

        return (int) $this->items[$key]['value'];
    }

    public function isShared(): bool
    {
        return false;
    }

    public function identity(): string
    {
        return 'memory:' . spl_object_id($this);
    }

    public function evictionPolicy(): ?string
    {
        $this->guard();

        return 'noeviction';
    }

    /**
     * Test helper: make every operation fail like an unreachable store.
     */
    public function setFailing(bool $failing): void
    {
        $this->failing = $failing;
    }

    public function has(string $key): bool
    {
        return $this->live($key);
    }

    /**
     * @return list<string>
     */
    public function keys(): array
    {
        return array_values(array_filter(array_keys($this->items), fn (string $k): bool => $this->live($k)));
    }

    private function live(string $key): bool
    {
        if (!isset($this->items[$key])) {
            return false;
        }
        if ($this->items[$key]['expires'] <= $this->now()) {
            unset($this->items[$key]);

            return false;
        }

        return true;
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    private function guard(): void
    {
        if ($this->failing) {
            throw new NonceStoreException('nonce store unavailable');
        }
    }
}
