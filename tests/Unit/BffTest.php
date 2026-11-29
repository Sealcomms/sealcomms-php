<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use Nyholm\Psr7\Request;
use PHPUnit\Framework\TestCase;
use Sealcomms\Bff\BffMisconfiguredException;
use Sealcomms\Bff\BffSigner;
use Sealcomms\Bff\InvalidCarrierException;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Http\Attributes;
use Sealcomms\Tests\Support\Harness;
use Sealcomms\Time\FrozenClock;

final class BffTest extends TestCase
{
    private const WEB = 'web-bff-secret-0123456789abcdef-0123456789';
    private const ADMIN = 'admin-bff-secret-fedcba9876543210-98765432';

    private function harness(bool $require = false): Harness
    {
        return new Harness(['bff_clients' => ['web' => self::WEB, 'admin' => self::ADMIN], 'require_route_signature' => $require ? 'true' : '']);
    }

    /**
     * The browser seals for POST /bff/notes/7; the BFF calls PUT /api/v1/notes/7.
     */
    private function forward(Harness $h, string $binding, BffSigner $signer, ?callable $tamper = null): \Psr\Http\Message\ResponseInterface
    {
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'POST', '/bff/notes/7', '', ['title' => 'x']);
        $browser = new Request('POST', 'https://app.example.test/bff/notes/7', ['content-type' => 'application/json'], json_encode(['request' => $sealed->payload]));
        $api = new Request('PUT', 'https://api.internal/api/v1/notes/7', ['x-sealcomms-route' => 'forged']);
        $api = $signer->sign($api, $browser, 'POST', '/bff/notes/7');
        if ($tamper !== null) {
            $api = $tamper($api);
        }
        $request = $h->request('PUT', '/api/v1/notes/7', ['authorization' => 'Bearer tok', 'content-type' => 'application/json'], (string) $browser->getBody());
        foreach (['x-sealcomms-client', 'x-sealcomms-route', 'x-sealcomms-route-signature'] as $name) {
            if ($api->hasHeader($name)) {
                $request = $request->withHeader($name, $api->getHeaderLine($name));
            }
        }

        return $h->send($request);
    }

    public function testBffMappingIsAccepted(): void
    {
        $h = $this->harness();
        $binding = $h->login('tok')['binding'];
        $direct = $this->forward($h, $binding, new BffSigner('web', self::WEB, $h->clock));
        self::assertSame('client_mismatch', Harness::errorCode($direct), 'a direct session cannot be used through a BFF');
        self::assertSame(403, $direct->getStatusCode());
        self::assertSame('bff_client_mismatch', $h->listener->last()->type->value);
        $h->sessions->clients['tok'] = 'web';
        $response = $this->forward($h, $binding, new BffSigner('web', self::WEB, $h->clock));
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('web', $h->handler->last->getAttribute(Attributes::BFF_CLIENT));
        self::assertTrue($h->handler->last->getAttribute(Attributes::VIA_BFF));
        self::assertFalse($h->handler->last->hasHeader('x-sealcomms-route'));
    }

    public function testWrongSecretOrClientIsRefused(): void
    {
        $h = $this->harness();
        $binding = $h->login('tok')['binding'];
        $wrong = $this->forward($h, $binding, new BffSigner('web', self::ADMIN, $h->clock));
        self::assertSame('route_signature', Harness::errorCode($wrong));
        self::assertSame('route_signature_invalid', $h->listener->last()->type->value);
        self::assertSame('route_signature', Harness::errorCode($this->forward($h, $binding, new BffSigner('mobile', str_repeat('m', 40), $h->clock))));
        $late = new FrozenClock(Harness::NOW + 120);
        self::assertSame('route_signature', Harness::errorCode($this->forward($h, $binding, new BffSigner('web', self::WEB, $late))));
    }

    public function testDirectAccessWithoutRequirement(): void
    {
        $h = $this->harness();
        $binding = $h->login('tok')['binding'];
        self::assertSame(200, $h->sealed('tok', $binding, 'GET', '/api/v1/notes')['response']->getStatusCode());
    }

    public function testRequiredRouteSignatureRefusesDirectAccess(): void
    {
        $h = $this->harness(true);
        $login = $h->login('tok');
        self::assertSame('route_signature_required', Harness::errorCode($login['response']), 'a direct login is refused too');
        $binding = random_bytes(32);
        $h->sessions->attach('tok', $binding, 'admin');
        $direct = $h->sealed('tok', $binding, 'GET', '/api/v1/notes')['response'];
        self::assertSame(403, $direct->getStatusCode());
        self::assertSame('route_signature_required', Harness::errorCode($direct));
        self::assertSame('route_signature_missing', $h->listener->last()->type->value);
        self::assertSame(200, $this->forward($h, $binding, new BffSigner('admin', self::ADMIN, $h->clock))->getStatusCode());
        self::assertSame(200, $h->send($h->request('GET', '/api/v1/public/ping'))->getStatusCode(), 'excluded routes are not affected');
    }

    public function testRequiredRouteSignatureNeedsAClient(): void
    {
        $h = new Harness(['require_route_signature' => 'yes']);
        self::assertSame('misconfigured', $h->details()['sealcomms']['state']);
    }

    public function testSignerConfiguration(): void
    {
        $bad = BffSigner::fromEnv(['SEALCOMMS_BFF_CLIENT_ID' => 'web', 'SEALCOMMS_BFF_SECRET' => 'short']);
        self::assertFalse($bad->isConfigured());
        $this->expectException(BffMisconfiguredException::class);
        $bad->routeHeaders('GET', '/a', 'GET', '/b', base64_encode(random_bytes(24)));
    }

    public function testNonceExtraction(): void
    {
        $nonce = random_bytes(24);
        $payload = base64_encode($nonce . random_bytes(40));
        self::assertSame(base64_encode($nonce), BffSigner::extractNonce(new Request('GET', '/x', ['x-sealcomms-proof' => $payload])));
        self::assertSame(base64_encode($nonce), BffSigner::extractNonce(new Request('POST', '/x', ['content-type' => 'application/json'], json_encode(['request' => $payload]))));
        self::assertSame(base64_encode($nonce), BffSigner::extractNonce(new Request('POST', '/x', ['content-type' => 'multipart/form-data; boundary=a', 'x-sealcomms-nonce' => base64_encode($nonce)])));
        self::assertNull(BffSigner::extractNonce(new Request('POST', '/x', ['content-type' => 'multipart/form-data; boundary=a', 'x-sealcomms-nonce' => base64_encode('short')])));
        self::assertNull(BffSigner::extractNonce(new Request('POST', '/x', ['content-type' => 'application/json'], '{"title":"x"}')));

        $signer = new BffSigner('web', self::WEB);
        $api = $signer->sign(new Request('GET', '/api/v1/public', ['x-sealcomms-route' => 'forged']), new Request('GET', '/public'), 'GET', '/public');
        self::assertFalse($api->hasHeader('x-sealcomms-route'), 'no nonce: no route headers, incoming ones removed');
        self::assertSame(['x-forwarded-host' => 'app.example.test:8443', 'x-forwarded-proto' => 'https', 'x-forwarded-for' => '203.0.113.9'], BffSigner::forwardedHeaders('App.Example.Test:8443', 'HTTPS', '203.0.113.9'));
    }

    public function testUndecodableCarriersAreRefusedByTheBff(): void
    {
        $short = base64_encode(random_bytes(39));
        $cases = [
            'bad proof' => new Request('GET', '/x', ['x-sealcomms-proof' => '***']),
            'short proof' => new Request('GET', '/x', ['x-sealcomms-proof' => $short]),
            'short json request' => new Request('POST', '/x', ['content-type' => 'application/json'], json_encode(['request' => $short])),
            'bad nonce header' => new Request('POST', '/x', ['content-type' => 'multipart/form-data; boundary=a', 'x-sealcomms-nonce' => base64_encode('short')]),
            'multipart without nonce' => new Request('POST', '/x', ['content-type' => 'multipart/form-data; boundary=a']),
        ];
        $signer = new BffSigner('web', self::WEB);
        foreach ($cases as $name => $browser) {
            try {
                BffSigner::nonceOf($browser);
                self::fail($name);
            } catch (InvalidCarrierException) {
                self::addToAssertionCount(1);
            }
            try {
                $signer->sign(new Request('POST', '/api/x'), $browser, 'POST', '/x');
                self::fail($name);
            } catch (InvalidCarrierException) {
                self::addToAssertionCount(1);
            }
        }
        $plainMultipart = (new \Nyholm\Psr7\ServerRequest('POST', '/x', ['content-type' => 'multipart/form-data; boundary=a']))->withParsedBody(['title' => 'x']);
        self::assertNull(BffSigner::nonceOf($plainMultipart), 'a multipart form without request is not a sealed carrier');

        $answer = (new BffSigner('web', self::WEB, new FrozenClock(Harness::NOW)))->invalidPayloadResponse();
        self::assertSame(400, $answer->status);
        self::assertSame('invalid_payload', $answer->headers['x-sealcomms-error']);
        self::assertSame(['sealcomms_error' => ['code' => 'invalid_payload', 'server_time' => '2026-11-29T12:34:56Z']], json_decode($answer->body, true));
    }
}
