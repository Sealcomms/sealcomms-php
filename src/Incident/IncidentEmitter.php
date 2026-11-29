<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Emits incident events without ever letting a listener failure reach the request path.
 *
 * State incidents keep their open state in a shared IncidentStateStore, so they work per request (PHP-FPM):
 * a raise is emitted at most once per $raiseInterval seconds while the incident is open (0 = every occurrence),
 * and a clear is emitted once, by the first recovery after a raise. production_disable_attempt is emitted at most
 * once per $onceInterval seconds. If the state store fails, the event is emitted anyway.
 */
final class IncidentEmitter
{
    private const OPEN_TTL = 604800;

    private readonly IncidentStateStore $state;

    public function __construct(
        private readonly ?EventDispatcherInterface $dispatcher = null,
        private readonly ?LoggerInterface $logger = null,
        ?IncidentStateStore $state = null,
        private readonly int $raiseInterval = 60,
        private readonly int $onceInterval = 3600,
    ) {
        $this->state = $state ?? new InMemoryIncidentStateStore();
    }

    public function emit(IncidentEvent $event): void
    {
        if ($event->type->isState() && $event->state === IncidentState::Raise) {
            if (!$this->raise($event->type)) {
                return;
            }
        } elseif ($event->type === IncidentType::ProductionDisableAttempt) {
            if (!$this->claim('once:' . $event->type->value, $this->onceInterval)) {
                return;
            }
        }
        $this->dispatch($event);
    }

    /**
     * Sends a clear for a state incident only when it is open (raised and not yet cleared).
     *
     * @param array<string, mixed> $context
     */
    public function clear(IncidentType $type, array $context = []): void
    {
        try {
            if (!$this->state->release('open:' . $type->value)) {
                return;
            }
            $this->state->release('raise:' . $type->value);
        } catch (Throwable) {
            return;
        }
        $this->dispatch(new IncidentEvent($type, IncidentState::Clear, true, $type->value, null, $context));
    }

    public function isOpen(IncidentType $type): bool
    {
        try {
            if ($this->state->claim('open:' . $type->value, self::OPEN_TTL)) {
                $this->state->release('open:' . $type->value);

                return false;
            }

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    private function raise(IncidentType $type): bool
    {
        try {
            $this->state->claim('open:' . $type->value, self::OPEN_TTL);
        } catch (Throwable) {
            return true;
        }

        return $this->raiseInterval <= 0 || $this->claim('raise:' . $type->value, $this->raiseInterval);
    }

    private function claim(string $key, int $ttl): bool
    {
        try {
            return $this->state->claim($key, $ttl);
        } catch (Throwable) {
            return true;
        }
    }

    private function dispatch(IncidentEvent $event): void
    {
        if ($this->dispatcher === null) {
            return;
        }
        try {
            $this->dispatcher->dispatch($event);
        } catch (Throwable) {
            // Swallowed on purpose; logged without context so nothing sensitive leaks.
            $this->logger?->error('sealcomms: incident listener failed');
        }
    }
}
