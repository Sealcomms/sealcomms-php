<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\TestCase;
use Sealcomms\Bff\BffSigner;
use Sealcomms\Crypto\RouteSignature;
use Sealcomms\Tests\Support\Vectors;
use Sealcomms\Time\FrozenClock;
use Sealcomms\Time\TimeFormat;

final class BffRouteTest extends TestCase
{
    public function testRouteSignatures(): void
    {
        $v = Vectors::load('bff-route.json');
        self::assertSame(count($v['secrets']), count(array_unique($v['secrets'])));
        self::assertGreaterThanOrEqual(32, min(array_map('strlen', $v['secrets'])));
        foreach ($v['cases'] as $c) {
            self::assertSame($c['minute'], TimeFormat::minute($c['timestamp']));
            $string = RouteSignature::stringToSign($c['client'], $c['route'], $c['api_method'], $c['api_path'], $c['minute'], $c['nonce_b64']);
            self::assertSame($c['string_to_sign'], $string, $c['name']);
            self::assertSame($c['signature'], RouteSignature::sign($v['secrets'][$c['client']], $string));
            self::assertTrue(RouteSignature::verify($v['secrets'], $c['client'], $c['route'], $c['api_method'], $c['api_path'], $c['nonce_b64'], $c['signature'], $c['timestamp'] + 59));

            [$browserMethod, $browserPath] = explode(' ', $c['route'], 2);
            $signer = new BffSigner($c['client'], $c['secret'], new FrozenClock($c['timestamp']));
            $headers = $signer->routeHeaders($browserMethod, $browserPath, $c['api_method'], $c['api_path'], $c['nonce_b64']);
            self::assertSame($c['signature'], $headers['x-sealcomms-route-signature']);
            self::assertSame($c['route'], $headers['x-sealcomms-route']);
            self::assertSame($c['client'], $headers['x-sealcomms-client']);
        }
    }
}
