<?php

declare(strict_types=1);

namespace Sealcomms\Config;

enum TransportState: string
{
    case Secure = 'secure';
    case Plain = 'plain';
    case Misconfigured = 'misconfigured';
}
