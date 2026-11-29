<?php

declare(strict_types=1);

namespace Sealcomms\Crypto;

use Sealcomms\Encoding\Base64;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Time\TimeFormat;

/**
 * BFF route signature (SPEC 6.10).
 */
final class RouteSignature
{
    public static function route(string $browserMethod, string $browserPath): string
    {
        return strtoupper($browserMethod) . ' ' . PathNormalizer::normalize($browserPath);
    }

    public static function stringToSign(string $client, string $route, string $apiMethod, string $apiPath, string $minute, string $nonceB64): string
    {
        return $client . "\n" . $route . "\n" . strtoupper($apiMethod) . ' ' . $apiPath . "\n" . $minute . "\n" . $nonceB64;
    }

    public static function sign(string $secret, string $stringToSign): string
    {
        return Base64::encode(hash_hmac('sha256', $stringToSign, $secret, true));
    }

    /**
     * Accepts MINUTE(now), MINUTE(now - 60) and MINUTE(now + 60), in constant time per comparison.
     *
     * @param array<string, string> $secrets client id => secret
     */
    public static function verify(
        array $secrets,
        ?string $client,
        string $route,
        string $apiMethod,
        string $apiPath,
        string $nonceB64,
        ?string $signature,
        int $now,
    ): bool {
        if ($client === null || $signature === null || !isset($secrets[$client])) {
            return false;
        }
        $apiPath = PathNormalizer::normalize($apiPath);
        $ok = false;
        foreach ([0, -60, 60] as $delta) {
            $expected = self::sign($secrets[$client], self::stringToSign($client, $route, $apiMethod, $apiPath, TimeFormat::minute($now + $delta), $nonceB64));
            $ok = hash_equals($expected, $signature) || $ok;
        }

        return $ok;
    }
}
