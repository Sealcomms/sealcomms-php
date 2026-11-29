<?php

declare(strict_types=1);

namespace Sealcomms\Incident;

enum IncidentState: string
{
    case Raise = 'raise';
    case Clear = 'clear';
}
