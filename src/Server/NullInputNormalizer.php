<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * Leaves input as decrypted, for hosts whose framework normalizes the replaced input itself.
 */
final class NullInputNormalizer implements InputNormalizer
{
    public function normalize(mixed $input, array $passwordFields): mixed
    {
        return $input;
    }
}
