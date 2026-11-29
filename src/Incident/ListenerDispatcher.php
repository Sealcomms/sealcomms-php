<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Minimal PSR-14 dispatcher that forwards incident events to IncidentListener instances,
 * for hosts without their own event dispatcher.
 */
final class ListenerDispatcher implements EventDispatcherInterface
{
    /** @var list<IncidentListener> */
    private array $listeners;

    public function __construct(IncidentListener ...$listeners)
    {
        $this->listeners = array_values($listeners);
    }

    public function addListener(IncidentListener $listener): void
    {
        $this->listeners[] = $listener;
    }

    public function dispatch(object $event): object
    {
        if ($event instanceof IncidentEvent) {
            foreach ($this->listeners as $listener) {
                $listener->handle($event);
            }
        }

        return $event;
    }
}
