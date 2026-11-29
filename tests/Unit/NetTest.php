<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Sealcomms\Net\IpRange;
use Sealcomms\Net\TrustedProxies;

final class NetTest extends TestCase
{
    public function testRanges(): void
    {
        self::assertTrue(IpRange::parse('10.0.0.0/8')->contains('10.255.1.1'));
        self::assertFalse(IpRange::parse('10.0.0.0/8')->contains('11.0.0.1'));
        self::assertTrue(IpRange::parse('192.168.1.7')->contains('192.168.1.7'));
        self::assertTrue(IpRange::parse('2001:db8::/32')->contains('2001:db8:1::5'));
        self::assertFalse(IpRange::parse('2001:db8::/32')->contains('10.0.0.1'));
        self::assertTrue(IpRange::parse('10.0.0.0/8')->contains('::ffff:10.1.1.1'));
        self::assertNull(IpRange::parse('10.0.0.0/33'));
        self::assertNull(IpRange::parse('example.com'));
    }

    public function testAudience(): void
    {
        $proxies = new TrustedProxies('10.0.0.1');
        $request = fn (string $uri, array $headers, string $peer) => new ServerRequest('GET', $uri, $headers, null, '1.1', ['REMOTE_ADDR' => $peer]);
        self::assertSame('app.example.test', $proxies->audience($request('https://APP.example.test/x', ['host' => 'APP.example.test:443'], '203.0.113.1')));
        self::assertSame('app.example.test:8443', $proxies->audience($request('https://app.example.test:8443/x', ['host' => 'app.example.test:8443'], '203.0.113.1')));
        self::assertSame('app.example.test:443', $proxies->audience($request('http://app.example.test/x', ['host' => 'app.example.test:443'], '203.0.113.1')), 'port dropped only for the scheme default');
        self::assertSame('[2001:db8::1]:8080', $proxies->audience($request('http://[2001:db8::1]:8080/x', ['host' => '[2001:db8::1]:8080'], '203.0.113.1')));
        self::assertSame('[2001:db8::1]', $proxies->audience($request('http://[2001:db8::1]/x', ['host' => '[2001:db8::1]:80'], '203.0.113.1')));
        $forwarded = ['host' => 'api.internal', 'x-forwarded-host' => 'Public.Example.Test', 'x-forwarded-proto' => 'https'];
        self::assertSame('api.internal', $proxies->audience($request('http://api.internal/x', $forwarded, '203.0.113.1')), 'untrusted peer');
        self::assertSame('public.example.test', $proxies->audience($request('http://api.internal/x', $forwarded, '10.0.0.1')));
        self::assertSame('api.internal', (new TrustedProxies(''))->audience($request('http://api.internal/x', $forwarded, '10.0.0.1')), 'empty list trusts nobody');
    }

    public function testClientIp(): void
    {
        $proxies = new TrustedProxies(['10.0.0.0/8']);
        $request = fn (string $peer, string $xff) => new ServerRequest('GET', '/', $xff === '' ? [] : ['x-forwarded-for' => $xff], null, '1.1', ['REMOTE_ADDR' => $peer]);
        self::assertSame('203.0.113.1', $proxies->clientIp($request('203.0.113.1', '198.51.100.1')));
        self::assertSame('198.51.100.1', $proxies->clientIp($request('10.0.0.1', '198.51.100.1')));
        self::assertSame('198.51.100.1', $proxies->clientIp($request('10.0.0.1', '6.6.6.6, 198.51.100.1, 10.0.0.2')));
        self::assertSame('10.0.0.1', $proxies->clientIp($request('10.0.0.1', '')));
    }

    public function testTruncation(): void
    {
        self::assertSame('203.0.113.0', TrustedProxies::truncate('203.0.113.77'));
        self::assertSame('2001:db8:85a3::', TrustedProxies::truncate('2001:0db8:85a3:0000:0000:8a2e:0370:7334'));
        self::assertNull(TrustedProxies::truncate('nope'));
    }
}
