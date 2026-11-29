<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Stream;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sealcomms\Bff\BffSigner;
use Sealcomms\Client\DetailsDecider;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Config\Config;
use Sealcomms\Config\TransportState;
use Sealcomms\Encoding\StrictJson;
use Sealcomms\Envelope\FileManifestEntry;
use Sealcomms\Http\ConfirmSessionMiddleware;
use Sealcomms\Incident\FileIncidentStateStore;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\Server\StreamDownloadSource;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Store\RedisNonceStore;
use Sealcomms\Tests\Support\FakePredis;
use Sealcomms\Tests\Support\Harness;
use Sealcomms\Tests\Support\Keys;

final class SecurityReviewTest extends TestCase
{
    public function testHeadIsRefusedOnProtectedRoutes(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'HEAD', '/api/v1/notes');
        $calls = $h->handler->calls;
        $response = $h->send($h->request('HEAD', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]));
        self::assertSame(405, $response->getStatusCode());
        self::assertSame('unsupported_method', Harness::errorCode($response));
        self::assertSame($calls, $h->handler->calls);
    }

    public function testAllowlistedHeadersAreSealedAndRemovedFromTheWire(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->handler->respond = static fn () => new Response(201, [
            'content-type' => 'application/json', 'Location' => '/api/v1/notes/7', 'x-total-count' => '1',
            'set-cookie' => 'a=b', 'x-other' => 'wire',
        ], '{"id":7}');
        $result = $h->sealed('tok', $binding, 'POST', '/api/v1/notes', ['t' => 1]);
        $wire = $result['response'];
        self::assertFalse($wire->hasHeader('location'));
        self::assertFalse($wire->hasHeader('x-total-count'));
        self::assertSame('a=b', $wire->getHeaderLine('set-cookie'));
        self::assertSame('wire', $wire->getHeaderLine('x-other'));
        $opened = $h->open($binding, $result['sealed'], $wire);
        self::assertSame(['location' => '/api/v1/notes/7', 'x-total-count' => '1'], $opened->headers());

        foreach (['set-cookie', 'Location', 'connection'] as $bad) {
            self::assertSame(TransportState::Misconfigured, (new Harness(['response_headers' => [$bad]]))->server->state(), $bad);
        }
    }

    public function testDetailsSignParamsAndPublishedExclusions(): void
    {
        $h = new Harness(['published_exclusions' => ['/api/v1/public/**']]);
        $details = $h->details();
        self::assertSame(['/api/v1/public/**'], $details['sealcomms']['excluded_routes']);
        self::assertSame(240, $details['sealcomms']['params']['replay_ttl']);
        $decision = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertTrue($decision->verified);
        self::assertSame(['/api/v1/public/**'], $decision->excludedRoutes);

        $details['sealcomms']['excluded_routes'][] = '/api/v1/**';
        self::assertSame('details_signature', DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW)->incident);
        self::assertSame(TransportState::Misconfigured, (new Harness(['published_exclusions' => ['public.links']]))->server->state(), 'path patterns only');
    }

    public function testRawBodyTakesItsMediaType(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $types = [];
        $h->handler->respond = static function (ServerRequestInterface $r) use (&$types) {
            $types[] = $r->getHeaderLine('content-type');

            return new Response(204);
        };
        $h->rawUpload('tok', $binding, 'PUT', '/api/v1/notes/7/content', '{"looks":"like json"}');
        self::assertSame(['text/plain;charset=utf-8'], $types);
    }

    public function testBffAllowlistThroughTheMiddleware(): void
    {
        $secret = 'web-bff-secret-0123456789abcdef-0123456789';
        $config = ['bff_clients' => ['web' => $secret], 'bff_routes' => ['web' => [['browser' => 'GET /bff/notes/{id}', 'api' => 'GET /api/v1/notes/{id}']]]];
        $h = new Harness($config);
        $binding = random_bytes(32);
        $h->sessions->attach('tok', $binding, 'web');
        $signer = new BffSigner('web', $secret, $h->clock);
        $send = function (string $browserPath, string $apiPath) use ($h, $binding, $signer) {
            $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', $browserPath);
            $request = $h->request('GET', $apiPath, ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]);
            foreach ($signer->routeHeaders('GET', $browserPath, 'GET', $apiPath, $sealed->nonceBase64()) as $name => $value) {
                $request = $request->withHeader($name, $value);
            }

            return $h->send($request);
        };
        self::assertSame(200, $send('/bff/notes/7', '/api/v1/notes/7')->getStatusCode());
        $refused = $send('/bff/notes/7', '/api/v1/notes/8');
        self::assertSame(403, $refused->getStatusCode());
        self::assertSame('route_not_allowed', Harness::errorCode($refused));
        self::assertSame('route_not_allowed', $h->listener->last()->type->value);

        $production = Config::fromArray(['transport_key' => Keys::transport(), 'signing_key' => Keys::signingCurrent(), 'bff_clients' => ['web' => $secret]], true);
        self::assertSame(TransportState::Misconfigured, $production->state(new RedisNonceStore(new FakePredis())));
        self::assertStringContainsString('every route is allowed', implode("\n", Config::fromArray(['bff_clients' => ['web' => $secret]], false)->warnings()));
        self::assertSame(TransportState::Misconfigured, (new Harness(['bff_clients' => ['web' => $secret], 'bff_routes' => ['web' => [['browser' => 'GET /a', 'api' => 'GET /b/{id}']]]]))->server->state(), 'API placeholder missing from the browser pattern');
    }

    public function testConfirmSessionMiddleware(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $inner = $h->handler;
        $confirm = new ConfirmSessionMiddleware($h->sessions);
        $handler = new class ($confirm, $inner) implements RequestHandlerInterface {
            public function __construct(private ConfirmSessionMiddleware $m, private RequestHandlerInterface $next)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->m->process($request, $this->next);
            }
        };
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $request = $h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]);
        self::assertSame(200, $h->middleware->process($request, $handler)->getStatusCode());
        $h->sessions->hostSession = 'another';
        $calls = $inner->calls;
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $refused = $h->middleware->process($h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]), $handler);
        self::assertSame(401, $refused->getStatusCode());
        self::assertSame('missing_key', Harness::errorCode($refused));
        self::assertSame($calls, $inner->calls);
    }

    public function testRateKeyAndOutstandingCap(): void
    {
        $h = new Harness(['handshake_per_minute' => 2]);
        $h->handshake('2001:db8:1:2::1');
        $h->handshake('2001:db8:1:2::ffff');
        $limited = $h->send($h->request('POST', '/sealcomms/handshake', [], null, ['REMOTE_ADDR' => '2001:db8:1:2:abcd::9']));
        self::assertSame('rate_limited', Harness::errorCode($limited), 'IPv6 addresses of one /64 share a rate key');
        $h->handshake('2001:db8:1:3::1');

        $untrusted = $h->request('POST', '/sealcomms/handshake', ['x-forwarded-for' => '198.51.100.1'], null, ['REMOTE_ADDR' => '2001:db8:1:2::7']);
        self::assertSame('rate_limited', Harness::errorCode($h->send($untrusted)), 'x-forwarded-for from an untrusted peer is ignored');

        $cap = new Harness(['handshake_max_outstanding' => 100, 'handshake_per_minute' => 1000]);
        for ($i = 0; $i < 100; $i++) {
            $cap->handshake('10.' . $i . '.0.1');
        }
        $over = $cap->send($cap->request('POST', '/sealcomms/handshake'));
        self::assertSame(429, $over->getStatusCode());
        self::assertSame('handshake_rate_limited', $cap->listener->last()->type->value);
        $cap->clock->advance(2 * 120);
        $share = new Harness(['handshake_max_outstanding' => 100, 'handshake_per_minute' => 1000]);
        for ($i = 1; $i <= 10; $i++) {
            $share->handshake('198.51.100.' . $i);
        }
        self::assertSame('rate_limited', Harness::errorCode($share->send($share->request('POST', '/sealcomms/handshake', [], null, ['REMOTE_ADDR' => '198.51.100.77']))), 'one /24 holds at most 10 % of the cap');
        $share->handshake('198.51.101.1');
        $consumed = new Harness(['handshake_max_outstanding' => 100, 'handshake_per_minute' => 1000]);
        for ($i = 0; $i < 5; $i++) {
            $consumed->login('t' . $i);
        }
        $counters = array_filter($consumed->store->keys(), static fn (string $k): bool => str_starts_with($k, 'sealcomms:handshake-outstanding:all:'));
        self::assertSame(['0'], array_values(array_unique(array_map(static fn (string $k): string => (string) $consumed->store->increment($k, 0, 240), $counters))), 'consumed handshakes are released');
        self::assertSame(200, $cap->login('tok')['response']->getStatusCode(), 'the cap frees up as windows pass');
    }

    public function testProductionEnvironmentRule(): void
    {
        foreach (['local' => false, ' Testing ' => false, 'development' => false, 'staging' => true, 'prod-eu' => true, 'qa' => true, '' => true] as $name => $production) {
            self::assertSame($production, Config::isProductionEnvironment((string) $name), (string) $name);
            self::assertSame($production, Config::fromArray(['environment' => (string) $name])->production);
        }
        self::assertTrue(Config::isProductionEnvironment(null));
        self::assertTrue(Config::fromEnv([])->production);
    }

    public function testNonceStoreDedicationInProduction(): void
    {
        $base = ['transport_key' => Keys::transport(), 'signing_key' => Keys::signingCurrent(), 'environment' => 'production'];
        $redis = new FakePredis();
        $store = new RedisNonceStore($redis, '', 'redis://@10.0.0.5:6379/2');
        self::assertSame(TransportState::Secure, Config::fromArray($base + ['host_store_identities' => ['redis://@10.0.0.5:6379/0']])->state($store));
        self::assertSame(TransportState::Misconfigured, Config::fromArray($base + ['host_store_identities' => ['redis://@10.0.0.5:6379/2']])->state($store));
        $redis->policy = 'allkeys-lru';
        self::assertSame(TransportState::Misconfigured, Config::fromArray($base)->state(new RedisNonceStore($redis)));
        $refused = new FakePredis();
        $refused->configRefused = true;
        $config = Config::fromArray($base);
        self::assertSame(TransportState::Secure, $config->state(new RedisNonceStore($refused)));
        self::assertStringContainsString('could not be read', implode("\n", $config->warnings(new RedisNonceStore($refused))));
        self::assertSame('noeviction', (new InMemoryNonceStore())->evictionPolicy());
    }

    public function testStateIncidentsSurviveAcrossRequests(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-test-' . bin2hex(random_bytes(6));
        $store = new InMemoryNonceStore();
        $events = [];
        // A fresh server per request, as under PHP-FPM; only the file state is shared.
        $request = function (bool $storeDown) use ($dir, $store, &$events): void {
            $h = new Harness([], false, $store, [], true, new FileIncidentStateStore($dir));
            $store->setFailing($storeDown);
            $h->send($h->request('POST', '/sealcomms/handshake'));
            $store->setFailing(false);
            if (!$storeDown) {
                $h->sessions->attach('tok', $binding = random_bytes(32), null);
                $h->sealed('tok', $binding, 'GET', '/api/v1/notes');
            }
            $events = array_merge($events, $h->listener->types());
        };
        $request(true);
        $request(true);
        $request(true);
        $request(false);
        $request(false);
        self::assertSame(['replay_store_unavailable:raise', 'replay_store_unavailable:clear'], $events);
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }

    public function testProductionDisableAttemptIsThrottledAcrossRequests(): void
    {
        $dir = sys_get_temp_dir() . '/sealcomms-test-' . bin2hex(random_bytes(6));
        $count = 0;
        for ($i = 0; $i < 3; $i++) {
            $h = new Harness(['enabled' => 'false'], true, null, [], true, new FileIncidentStateStore($dir));
            $count += count(array_filter($h->listener->types(), static fn ($t) => $t === 'production_disable_attempt'));
        }
        self::assertSame(1, $count);
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }

    public function testUploadLimitsAreNotTampering(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $prefix = random_bytes(16);
        $send = function (int $error) use ($h, $binding, $prefix) {
            $sealed = RequestSealer::seal($binding, Harness::NOW, 'POST', '/api/v1/up', '', null, null, ['f0' => new FileManifestEntry('doc', 'a', 'text/plain', 5, $prefix)]);
            $request = $h->request('POST', '/api/v1/up', ['authorization' => 'Bearer tok', 'content-type' => 'multipart/form-data; boundary=x'])
                ->withParsedBody(['request' => $sealed->payload])
                ->withUploadedFiles(['f0' => $h->factory->createUploadedFile(Stream::create(''), 0, $error)]);

            return $h->send($request);
        };
        $events = count($h->listener->events);
        $tooLarge = $send(UPLOAD_ERR_INI_SIZE);
        self::assertSame(413, $tooLarge->getStatusCode());
        self::assertSame('payload_too_large', Harness::errorCode($tooLarge));
        self::assertSame('upload_failed', Harness::errorCode($send(UPLOAD_ERR_PARTIAL)));
        self::assertCount($events, $h->listener->events, 'no incident for upload limits');

        $post = $h->request('POST', '/api/v1/up', ['authorization' => 'Bearer tok', 'content-type' => 'multipart/form-data; boundary=x'], null, ['CONTENT_LENGTH' => (string) (PHP_INT_MAX >> 1)]);
        self::assertSame('payload_too_large', Harness::errorCode($h->send($post)));
    }

    public function testBffForwardedHeaders(): void
    {
        $incoming = new ServerRequest('GET', 'https://app.example.test/bff/notes', [
            'host' => 'app.example.test', 'x-forwarded-host' => 'evil.example', 'x-forwarded-for' => '6.6.6.6', 'x-forwarded-proto' => 'http',
        ], null, '1.1', ['REMOTE_ADDR' => '203.0.113.9']);
        self::assertSame(['x-forwarded-host' => 'app.example.test', 'x-forwarded-proto' => 'https', 'x-forwarded-for' => '203.0.113.9'], BffSigner::forwardedFrom($incoming));
        $viaProxy = new ServerRequest('GET', 'http://bff.internal/bff/notes', [
            'host' => 'bff.internal', 'x-forwarded-host' => 'App.Example.Test:8443', 'x-forwarded-for' => '198.51.100.1', 'x-forwarded-proto' => 'https',
        ], null, '1.1', ['REMOTE_ADDR' => '10.0.0.2']);
        self::assertSame(
            ['x-forwarded-host' => 'app.example.test:8443', 'x-forwarded-proto' => 'https', 'x-forwarded-for' => '198.51.100.1, 10.0.0.2'],
            BffSigner::forwardedFrom($viaProxy, new TrustedProxies('10.0.0.0/8')),
        );
    }

    public function testFileEtagChangesOnEveryWrite(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'sealcomms-etag');
        file_put_contents($path, str_repeat('x', 1000));
        touch($path, time() - 10);
        $source = fn () => new StreamDownloadSource(Stream::create(fopen($path, 'r')), 'a', 'text/plain');
        $a = $source()->etag();
        self::assertSame(substr(hash('sha256', str_repeat('x', 1000)), 0, 32), $a);
        self::assertSame($a, $source()->etag(), 'stable across segments');
        // Same size and restored mtime: the write still changes ctime, so the cached digest is not reused.
        file_put_contents($path, str_repeat('y', 1000));
        touch($path, time() - 10);
        self::assertNotSame($a, $source()->etag());
        unlink($path);
        self::assertSame('v42', (new StreamDownloadSource(Stream::create('abc'), 'a', 'text/plain', 'v42'))->etag(), 'host version id first');
        self::assertSame(32, strlen(StreamDownloadSource::validEtag(str_repeat('a', 129))));
        self::assertSame('abc', StreamDownloadSource::validEtag('abc'));
    }

    public function testStrictJson(): void
    {
        self::assertFalse(StrictJson::decode('{"a":1,"a":2}')[0]);
        self::assertFalse(StrictJson::decode('{"a":{"b":1,"b":1}}')[0]);
        self::assertFalse(StrictJson::decode('[{"x":1,"x":1}]')[0]);
        self::assertFalse(StrictJson::decode('{"a":"\ud800"}')[0]);
        self::assertTrue(StrictJson::decode('{"a":"😀"}')[0]);
        self::assertFalse(StrictJson::decode("{\"a\":\"\xff\"}")[0]);
        self::assertFalse(StrictJson::decode('{"a":1} x')[0]);
        self::assertTrue(StrictJson::decode('{"a\\"b":1,"a\\"c":[1,{"a":2}]}')[0]);
        self::assertFalse(StrictJson::isTransportInt(9007199254740992));
        self::assertTrue(StrictJson::isTransportInt(200));
    }
}
