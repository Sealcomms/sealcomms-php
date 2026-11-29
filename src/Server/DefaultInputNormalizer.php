<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * Trims strings and converts empty strings to null, recursively; password fields are skipped at any depth.
 */
final class DefaultInputNormalizer implements InputNormalizer
{
    public function normalize(mixed $input, array $passwordFields): mixed
    {
        if (is_string($input)) {
            $trimmed = trim($input);

            return $trimmed === '' ? null : $trimmed;
        }
        if (!is_array($input)) {
            return $input;
        }
        $out = [];
        foreach ($input as $key => $value) {
            $out[$key] = is_string($key) && in_array($key, $passwordFields, true) ? $value : $this->normalize($value, $passwordFields);
        }

        return $out;
    }
}
