<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Encoding\Base64;
use Sealcomms\Keys\SigningPublicKey;

/**
 * Pinned signing keys (SPEC 4.3): entries that do not decode to 32 bytes are ignored.
 */
final class PinnedKeys
{
    /**
     * @param list<string>|string $keys list or comma-separated string of base64 keys
     *
     * @return list<SigningPublicKey>
     */
    public static function parse(array|string $keys): array
    {
        if (is_string($keys)) {
            $keys = explode(',', $keys);
        }
        $out = [];
        foreach ($keys as $key) {
            $raw = is_string($key) ? Base64::decodeLength(trim($key), 32) : null;
            if ($raw !== null) {
                $out[] = SigningPublicKey::fromRaw($raw);
            }
        }

        return $out;
    }
}
