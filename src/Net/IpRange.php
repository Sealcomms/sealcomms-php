<?php

declare(strict_types=1);

namespace Sealcomms\Net;

/**
 * An IPv4/IPv6 address or CIDR range.
 */
final class IpRange
{
    private function __construct(private readonly string $network, private readonly int $bits, public readonly string $source)
    {
    }

    public static function parse(string $value): ?self
    {
        $value = trim($value);
        $parts = explode('/', $value, 2);
        $address = self::pack($parts[0]);
        if ($address === null) {
            return null;
        }
        $max = strlen($address) * 8;
        $bits = $max;
        if (isset($parts[1])) {
            if (preg_match('/^\d{1,3}$/', $parts[1]) !== 1 || (int) $parts[1] > $max) {
                return null;
            }
            $bits = (int) $parts[1];
        }

        return new self(self::mask($address, $bits), $bits, $value);
    }

    public function contains(string $ip): bool
    {
        $packed = self::pack($ip);
        if ($packed === null) {
            return false;
        }
        if (strlen($packed) !== strlen($this->network)) {
            // IPv4-mapped IPv6 peers are compared as IPv4.
            if (strlen($packed) === 16 && strlen($this->network) === 4 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
                $packed = substr($packed, 12);
            } else {
                return false;
            }
        }

        return hash_equals($this->network, self::mask($packed, $this->bits));
    }

    public static function pack(string $ip): ?string
    {
        $ip = trim($ip, " \t[]");
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($ip);

        return $packed === false ? null : $packed;
    }

    private static function mask(string $address, int $bits): string
    {
        $out = '';
        $length = strlen($address);
        for ($i = 0; $i < $length; $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $mask = $keep === 0 ? 0 : (0xff << (8 - $keep)) & 0xff;
            $out .= chr(ord($address[$i]) & $mask);
        }

        return $out;
    }
}
