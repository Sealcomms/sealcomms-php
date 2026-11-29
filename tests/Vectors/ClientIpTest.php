<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Vectors;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\Tests\Support\Vectors;

final class ClientIpTest extends TestCase
{
    public static function cases(): iterable
    {
        return Vectors::cases('client-ip.json');
    }

    #[DataProvider('cases')]
    public function testClientIpAndRateKey(array $c): void
    {
        $ip = (new TrustedProxies($c['trusted_proxies']))->resolveClientIp($c['peer'], $c['x_forwarded_for']);
        self::assertSame($c['expect']['client_ip'], $ip);
        self::assertSame($c['expect']['rate_key'], TrustedProxies::rateKey($ip));
    }
}
