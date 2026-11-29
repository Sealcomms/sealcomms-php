<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Emits incident events without ever letting a listener failure reach the request path.
 * Tracks the per-process open state of state incidents so a clear is sent only after a raise.
 */
final class IncidentEmitter
{
    /** @var array<string, bool> */
    private array $open = [];

    public function __construct(
        private readonly ?EventDispatcherInterface $dispatcher = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function emit(IncidentEvent $event): void
    {
        if ($event->type->isState() && $event->state !== null) {
            $this->open[$event->type->value] = $event->state === IncidentState::Raise;
        }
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

    /**
     * Sends a clear for a state incident only if this process raised it.
     *
     * @param array<string, mixed> $context
     */
    public function clear(IncidentType $type, array $context = []): void
    {
        if (($this->open[$type->value] ?? false) !== true) {
            return;
        }
        $this->emit(new IncidentEvent($type, IncidentState::Clear, true, $type->value, null, $context));
    }

    public function isOpen(IncidentType $type): bool
    {
        return $this->open[$type->value] ?? false;
    }
}
