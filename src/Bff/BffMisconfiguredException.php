<?php

declare(strict_types=1);

namespace Sealcomms\Bff;

use RuntimeException;

/**
 * The BFF has no valid client id or secret; it must answer 503 misconfigured (SPEC 4.2).
 */
final class BffMisconfiguredException extends RuntimeException
{
}
