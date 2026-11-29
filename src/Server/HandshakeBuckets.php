<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Net\IpRange;

/**
 * Prefix buckets of the handshake cap (SPEC 5.2): IPv4 /32 and /24, IPv6 /64, /56 and /48.
 */
final class HandshakeBuckets
{
    public const DEFAULT_SHARES = ['v4/32' => 2, 'v4/24' => 10, 'v6/64' => 2, 'v6/56' => 10, 'v6/48' => 25];

    /**
     * Bucket keys of a client address, "v4/<bits>:<masked>" or "v6/<bits>:<masked RFC 5952>"; [] when not an IP.
     *
     * @return list<string>
     */
    public static function keys(?string $ip): array
    {
        $packed = $ip === null ? null : IpRange::pack($ip);
        if ($packed === null) {
            return [];
        }
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        $family = strlen($packed) === 4 ? 'v4' : 'v6';
        $keys = [];
        foreach ($family === 'v4' ? [32, 24] : [64, 56, 48] as $bits) {
            $keys[] = $family . '/' . $bits . ':' . inet_ntop(self::mask($packed, $bits));
        }

        return $keys;
    }

    /**
     * Limit of one bucket: max(1, floor(cap * share / 100)).
     */
    public static function limit(int $cap, int $share): int
    {
        return max(1, intdiv($cap * $share, 100));
    }

    /**
     * "v4/32" or "v6/48" of a bucket key.
     */
    public static function prefixOf(string $key): string
    {
        return explode(':', $key, 2)[0];
    }

    private static function mask(string $packed, int $bits): string
    {
        $out = '';
        for ($i = 0, $n = strlen($packed); $i < $n; $i++) {
            $keep = max(0, min(8, $bits - 8 * $i));
            $out .= chr(ord($packed[$i]) & ((0xff << (8 - $keep)) & 0xff));
        }

        return $out;
    }
}
