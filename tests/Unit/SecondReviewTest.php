<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Sealcomms\Bff\BffSigner;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Incident\FileIncidentStateStore;
use Sealcomms\Route\InvalidRoutePatternException;
use Sealcomms\Route\RoutePattern;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Tests\Support\Harness;
use Sealcomms\Tests\Support\Keys;

final class SecondReviewTest extends TestCase
{
    public function testOverlongPathsAreRefusedBeforeExclusions(): void
    {
        $h = new Harness(['excluded_routes' => ['/api/v1/public/**']]);
        $long = '/api/v1/public/' . str_repeat('x', 2100);
        $response = $h->send($h->request('GET', $long));
        self::assertSame(414, $response->getStatusCode());
        self::assertSame('route_too_long', Harness::errorCode($response));
        self::assertSame(0, $h->handler->calls, 'never treated as excluded');
        self::assertSame('route_mismatch', $h->listener->last()->type->value);
        self::assertLessThanOrEqual(256, strlen((string) $h->listener->last()->context['path']));

        $deep = '/api/v1/public/' . implode('/', array_fill(0, 70, 'a'));
        self::assertSame('route_too_long', Harness::errorCode($h->send($h->request('GET', $deep))));
        self::assertSame(200, $h->send($h->request('GET', '/api/v1/public/ok'))->getStatusCode());
    }

    public function testQueryNamesOutsideTheGrammarAreRefused(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $response = $h->send($h->request('GET', '/api/v1/notes?a.b=1', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]));
        self::assertSame(400, $response->getStatusCode());
        self::assertSame('invalid_query', Harness::errorCode($response));
        self::assertSame(200, $h->sealed('tok', $binding, 'GET', '/api/v1/notes?filter[status]=open&tags[]=a')['response']->getStatusCode());

        $this->expectException(\InvalidArgumentException::class);
        RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes', 'a+b=1');
    }

    public function testPatternValidation(): void
    {
        foreach (['/a/**/b/**', "/a\tb", '/' . str_repeat('a', 2050), '/' . implode('/', array_fill(0, 65, 'a')), 'n.' . str_repeat('a', 300)] as $bad) {
            try {
                RoutePattern::compile($bad);
                self::fail('accepted ' . substr($bad, 0, 20));
            } catch (InvalidRoutePatternException) {
                self::addToAssertionCount(1);
            }
        }
        self::assertSame(TransportState::Misconfigured, (new Harness(['excluded_routes' => ['/a/**/b/**']]))->server->state());
        $captures = RoutePattern::compile('/files/{id}/**/raw')->match('/files/7/a/b/raw', true);
        self::assertSame(['id' => '7'], $captures);
        self::assertNull(RoutePattern::compile('/files/{id}')->match('/files/..', true));
        self::assertNull(RoutePattern::compile('/files/{id}')->match('/files/a%2Fb', true));
    }

    public function testPrefixSharesAndCoverage(): void
    {
        $base = ['transport_key' => Keys::transport(), 'signing_key' => Keys::signingCurrent(), 'require_shared_store' => 'false'];
        $c = Config::fromEnv(['SEALCOMMS_TRANSPORT_KEY' => Keys::transport(), 'SEALCOMMS_HANDSHAKE_PREFIX_SHARES' => 'v4/24=20, v6/48=50'], false);
        self::assertSame(['v4/32' => 2, 'v4/24' => 20, 'v6/64' => 2, 'v6/56' => 10, 'v6/48' => 50], $c->handshakePrefixShares);
        foreach (['v4/16=5', 'v4/24=0', 'v4/24=101', 'v4/24=x'] as $bad) {
            self::assertSame(TransportState::Misconfigured, Config::fromArray($base + ['handshake_prefix_shares' => $bad], false)->state(new InMemoryNonceStore()), $bad);
        }

        $uncovered = $base + ['published_exclusions' => ['/api/v1/public/**'], 'excluded_routes' => ['/api/v1/public/links']];
        self::assertSame(TransportState::Misconfigured, Config::fromArray($uncovered, false)->state(new InMemoryNonceStore()));
        $withBff = Config::fromArray($uncovered + ['bff_clients' => ['web' => str_repeat('w', 32)]], false);
        self::assertSame(TransportState::Secure, $withBff->state(new InMemoryNonceStore()));
        self::assertStringContainsString('not all covered', implode("\n", $withBff->warnings()));
        self::assertSame(TransportState::Secure, Config::fromArray($base + ['published_exclusions' => ['/api/v1/public/links'], 'excluded_routes' => ['/api/v1/public/**']], false)->state(new InMemoryNonceStore()));
    }

    public function testIncidentStateDirectoryMustBePrivate(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-perm-' . bin2hex(random_bytes(6));
        $store = new FileIncidentStateStore($dir);
        self::assertSame(0700, fileperms($dir) & 0777);
        self::assertTrue($store->claim('k', 60));
        self::assertFalse($store->claim('k', 60), 'one holder per claim');
        self::assertFalse((new FileIncidentStateStore($dir))->claim('k', 60), 'shared across instances');
        self::assertTrue($store->release('k'));
        self::assertFalse($store->release('k'));
        self::assertTrue($store->claim('short', 1));
        chmod($dir, 0755);
        try {
            new FileIncidentStateStore($dir);
            self::fail('accepted a group/world readable directory');
        } catch (\RuntimeException) {
            self::addToAssertionCount(1);
        }
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
        self::assertSame([], glob(sys_get_temp_dir() . '/sealcomms-perm-*.tmp') ?: []);
    }

    public function testExpiredClaimIsTakenOver(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-exp-' . bin2hex(random_bytes(6));
        $store = new FileIncidentStateStore($dir);
        $path = $dir . '/' . hash('sha256', 'old');
        file_put_contents($path, (string) (time() - 5));
        self::assertTrue($store->claim('old', 60));
        self::assertFalse($store->claim('old', 60));
        self::assertSame([$path, $path . '.lock'], glob($dir . '/*'), 'no temporary or stale files left');
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }

    public function testBffSendsThePeerWhenUntrusted(): void
    {
        $incoming = new \Nyholm\Psr7\ServerRequest('GET', 'https://app.example.test/x', ['host' => 'app.example.test', 'x-forwarded-for' => '6.6.6.6'], null, '1.1', ['REMOTE_ADDR' => '203.0.113.9']);
        self::assertSame('203.0.113.9', BffSigner::forwardedFrom($incoming)['x-forwarded-for']);
    }
}
