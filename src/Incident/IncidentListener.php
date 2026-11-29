<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

/**
 * Host listener contract (NOTES 2.1). Called synchronously; must not add secrets.
 */
interface IncidentListener
{
    public function handle(IncidentEvent $event): void;
}
