<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Sealcomms\Incident\IncidentEvent;
use Sealcomms\Incident\IncidentListener;

final class RecordingListener implements IncidentListener
{
    /** @var list<IncidentEvent> */
    public array $events = [];

    public function handle(IncidentEvent $event): void
    {
        $this->events[] = $event;
    }

    /**
     * @return list<string>
     */
    public function types(): array
    {
        return array_map(static fn (IncidentEvent $e): string => $e->type->value . ($e->state !== null ? ':' . $e->state->value : ''), $this->events);
    }

    public function last(): ?IncidentEvent
    {
        return $this->events === [] ? null : $this->events[count($this->events) - 1];
    }

    public function reset(): void
    {
        $this->events = [];
    }
}
