<?php

declare(strict_types=1);

namespace Sealcomms\Bff;

use RuntimeException;

/**
 * A sealed carrier is present but does not decode; the BFF answers 400 invalid_payload itself (SPEC 10 step 2).
 */
final class InvalidCarrierException extends RuntimeException
{
}
