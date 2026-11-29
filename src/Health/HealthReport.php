<?php

declare(strict_types=1);

namespace Sealcomms\Health;

use Sealcomms\Config\TransportState;

final class HealthReport
{
    /**
     * @param list<HealthItem> $items
     */
    public function __construct(public readonly TransportState $state, public readonly array $items)
    {
    }

    /**
     * False when any item failed; a check command exits non-zero then.
     */
    public function ok(): bool
    {
        foreach ($this->items as $item) {
            if ($item->status === HealthItem::FAIL) {
                return false;
            }
        }

        return true;
    }

    public function exitCode(): int
    {
        return $this->ok() ? 0 : 1;
    }

    /**
     * @return list<HealthItem>
     */
    public function withStatus(string $status): array
    {
        return array_values(array_filter($this->items, static fn (HealthItem $i): bool => $i->status === $status));
    }

    /**
     * Plain-text rendering for any console.
     */
    public function render(): string
    {
        $lines = ['sealcomms state: ' . $this->state->value];
        foreach ($this->items as $item) {
            $lines[] = sprintf('[%s] %s: %s', strtoupper($item->status), $item->name, $item->message);
        }

        return implode("\n", $lines) . "\n";
    }
}
