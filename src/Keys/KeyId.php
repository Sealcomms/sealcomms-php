<?php

declare(strict_types=1);

namespace Sealcomms\Keys;

/**
 * key_id(pub) = hex(SHA-256(pub)[0..8]) (SPEC 6.3).
 */
final class KeyId
{
    public static function of(string $publicKey): string
    {
        return substr(hash('sha256', $publicKey), 0, 16);
    }
}
