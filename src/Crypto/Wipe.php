<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

final class Wipe
{
    public static function all(?string &...$values): void
    {
        foreach ($values as &$value) {
            if (is_string($value) && $value !== '') {
                sodium_memzero($value);
            }
            $value = null;
        }
    }
}
