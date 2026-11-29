<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Unit;

use Nyholm\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Client\DetailsDecider;
use Sealcomms\Client\HandshakeVerifier;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Client\SessionSnapshot;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Http\Attributes;
use Sealcomms\Server\OpenedRequest;
use Sealcomms\Server\SealcommsServer;
use Sealcomms\Tests\Support\Harness;
use Sealcomms\Tests\Support\Keys;

final class ServerFlowTest extends TestCase
{
    protected function setUp(): void
    {
        SealcommsServer::resetProcessState();
    }

    public function testDetailsSecureVerifiesWithPinnedKeys(): void
    {
        $h = new Harness();
        $response = $h->send($h->request('GET', '/sealcomms/details'));
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('cache-control'));
        $details = Harness::json($response);
        self::assertSame('secure', $details['sealcomms']['state']);
        self::assertSame([Keys::signingCurrentPublic()], $details['sealcomms']['signing_keys']);
        self::assertSame(65536, $details['sealcomms']['params']['block_size']);
        self::assertSame(4194304, $details['sealcomms']['params']['segment_size']);
        $decision = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame('secure', $decision->outcome);
        self::assertTrue($decision->verified);
        self::assertSame('7701d26e3d766896', $decision->keyId);

        $wrongAudience = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], 'evil.example.test', Harness::NOW);
        self::assertSame('details_signature', $wrongAudience->incident);
    }

    public function testDetailsPlainAndMisconfiguredAreSigned(): void
    {
        $plain = new Harness(['enabled' => 'off']);
        $details = $plain->details();
        self::assertSame('plain', $details['sealcomms']['state']);
        self::assertArrayNotHasKey('public_key', $details['sealcomms']);
        $decision = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame(['outcome' => 'plain', 'verified' => true, 'signing_key_id' => '318550cabb36a258', 'signed_at' => Harness::NOW], $decision->toArray());

        $broken = new Harness(['replay_ttl' => 60]);
        $details = $broken->details();
        self::assertSame('misconfigured', $details['sealcomms']['state']);
        $decision = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame('unavailable', $decision->outcome);
        self::assertTrue($decision->verified);
    }

    public function testDetailsWithoutSigningKeyOutsideProduction(): void
    {
        $h = new Harness(['signing_key' => '']);
        $details = $h->details();
        self::assertSame('secure', $details['sealcomms']['state']);
        self::assertArrayNotHasKey('statement', $details['sealcomms']);
        self::assertSame('', $details['sealcomms']['signing_key_id']);
        self::assertSame('secure', DetailsDecider::decide($details, [], Harness::AUDIENCE, Harness::NOW, true)->outcome);
        self::assertSame('unavailable', DetailsDecider::decide($details, [], Harness::AUDIENCE, Harness::NOW)->outcome, 'no pins without dev');
        self::assertSame('details_signature', DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW)->incident);
        $handshake = $h->handshake();
        self::assertNull($handshake['signature']);
        self::assertSame('unverified', HandshakeVerifier::verify($handshake, [], Harness::AUDIENCE, Harness::NOW, true)->result);
        self::assertSame('invalid', HandshakeVerifier::verify($handshake, [], Harness::AUDIENCE, Harness::NOW)->result);
    }

    public function testHandshakeIsSignedForTheAudienceAndExpires(): void
    {
        $h = new Harness();
        $handshake = $h->handshake();
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $handshake['id']);
        self::assertSame(gmdate('Y-m-d\TH:i:s\Z', Harness::NOW + 120), $handshake['expires_at']);
        $ok = HandshakeVerifier::verify($handshake, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame(['result' => 'ok', 'signing_key_id' => '318550cabb36a258'], $ok->toArray());
        self::assertSame('invalid', HandshakeVerifier::verify($handshake, [Keys::signingCurrentPublic()], 'app.example.test:8443', Harness::NOW)->result);

        $stored = array_values(array_filter($h->store->keys(), static fn (string $k): bool => str_starts_with($k, 'sealcomms:handshake:') && !str_ends_with($k, ':buckets')));
        self::assertSame(['sealcomms:handshake:' . hash('sha256', $handshake['id'])], $stored);
    }

    public function testAudienceFollowsTrustedProxiesOnly(): void
    {
        $h = new Harness(['trusted_proxies' => '10.0.0.0/8']);
        $forwarded = ['x-forwarded-host' => 'public.example.test:8443', 'x-forwarded-proto' => 'https'];
        $untrusted = $h->send($h->request('GET', '/sealcomms/details', $forwarded));
        self::assertSame(Harness::AUDIENCE, Harness::json($untrusted)['sealcomms']['statement']['audience']);
        $trusted = $h->send($h->request('GET', '/sealcomms/details', $forwarded, null, ['REMOTE_ADDR' => '10.1.2.3']));
        self::assertSame('public.example.test:8443', Harness::json($trusted)['sealcomms']['statement']['audience']);
    }

    public function testLoginAttachesBindingAndSealsResponse(): void
    {
        $h = new Harness();
        $login = $h->login('tok1');
        self::assertSame(200, $login['response']->getStatusCode());
        self::assertSame($login['binding'], $h->sessions->bindings['tok1']);
        $opened = $h->open($login['binding'], $login['sealed'], $login['response']);
        self::assertSame('tok1', $opened->data()['token']);
        self::assertSame(gmdate('Y-m-d\TH:i:s\Z', Harness::NOW), $opened->data()['server_time']);
        // Password fields are never normalized; other strings are trimmed.
        self::assertSame(' secret ', $opened->data()['input']['password']);
        self::assertTrue($h->handler->last->getAttribute(Attributes::HANDSHAKE_ROUTE));
        self::assertInstanceOf(OpenedRequest::class, $h->handler->last->getAttribute(Attributes::OPENED));
    }

    public function testHandshakeIsSingleUse(): void
    {
        $h = new Harness();
        $handshake = $h->handshake();
        $pair = sodium_crypto_box_keypair();
        $binding = Kdf::binding(sodium_crypto_box_secretkey($pair), Base64::decode($handshake['public_key']), false);
        $send = function () use ($h, $handshake, $pair, $binding) {
            $sealed = RequestSealer::seal($binding, Harness::NOW, 'POST', Harness::LOGIN, '', ['email' => 'a']);
            $body = json_encode(['handshake' => ['id' => $handshake['id'], 'public_key' => Base64::encode(sodium_crypto_box_publickey($pair))], 'request' => $sealed->payload]);

            return $h->send($h->request('POST', Harness::LOGIN, ['content-type' => 'application/json'], $body));
        };
        self::assertSame(200, $send()->getStatusCode());
        $again = $send();
        self::assertSame(400, $again->getStatusCode());
        self::assertSame('handshake_expired', Harness::errorCode($again));
        self::assertSame('handshake_expired', $again->getHeaderLine('x-sealcomms-error'));
        self::assertSame('handshake_invalid', $h->listener->last()->type->value);
    }

    public function testFailedHandshakeRequestStillBurnsTheHandshake(): void
    {
        $h = new Harness();
        $handshake = $h->handshake();
        $body = json_encode(['handshake' => ['id' => $handshake['id'], 'public_key' => 'not-base64'], 'request' => 'x']);
        $first = $h->send($h->request('POST', Harness::LOGIN, ['content-type' => 'application/json'], $body));
        self::assertSame('handshake_invalid', Harness::errorCode($first));
        $second = $h->send($h->request('POST', Harness::LOGIN, ['content-type' => 'application/json'], $body));
        self::assertSame('handshake_expired', Harness::errorCode($second));

        $missing = $h->send($h->request('POST', Harness::LOGIN, ['content-type' => 'application/json'], json_encode(['request' => 'x'])));
        self::assertSame('handshake_required', Harness::errorCode($missing));
        self::assertSame('plain_request', $h->listener->last()->type->value);
    }

    public function testLowOrderClientKeyIsRefused(): void
    {
        $h = new Harness();
        $handshake = $h->handshake();
        $body = json_encode(['handshake' => ['id' => $handshake['id'], 'public_key' => Base64::encode(str_repeat("\0", 32))], 'request' => 'x']);
        self::assertSame('handshake_invalid', Harness::errorCode($h->send($h->request('POST', Harness::LOGIN, ['content-type' => 'application/json'], $body))));
    }

    public function testSealedGetWithQueryAndStatus(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->handler->respond = static fn (ServerRequestInterface $r) => new Response(422, ['content-type' => 'application/json', 'x-custom' => 'kept'], "{\n  \"errors\": {\"page\": [\"invalid\"]},\n  \"empty\": {}\n}");
        $result = $h->sealed('tok', $binding, 'GET', '/api/v1/notes?page=2&filter%5Bstatus%5D=open');
        $response = $result['response'];
        self::assertSame(200, $response->getStatusCode(), 'sealed JSON always travels as HTTP 200');
        self::assertSame('kept', $response->getHeaderLine('x-custom'));
        self::assertSame('no-store', $response->getHeaderLine('cache-control'));
        $opened = $h->open($binding, $result['sealed'], $response);
        self::assertSame(422, $opened->status());
        self::assertSame(['errors' => ['page' => ['invalid']], 'empty' => []], $opened->data());
        self::assertSame('{"errors":{"page":["invalid"]},"empty":{}}', json_encode(json_decode((string) sodium_crypto_secretbox_open(substr(base64_decode(Harness::json($response)['response']), 24), substr(base64_decode(Harness::json($response)['response']), 0, 24), $opened->minuteKey))->data));
        self::assertNull($h->handler->last->getParsedBody());
        self::assertFalse($h->handler->last->hasHeader('x-sealcomms-proof'));
        self::assertSame('s:tok', $h->handler->last->getAttribute(Attributes::OPENED)->scope);
    }

    public function testJsonBodyInputIsReplacedAndNormalized(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $result = $h->sealed('tok', $binding, 'POST', '/api/v1/notes', ['title' => '  Café  ', 'empty' => '', 'nested' => ['new_password' => ' x ', 'v' => ' y ']]);
        self::assertSame(200, $result['response']->getStatusCode());
        $data = $h->open($binding, $result['sealed'], $result['response'])->data();
        self::assertSame(['title' => 'Café', 'empty' => null, 'nested' => ['new_password' => ' x ', 'v' => 'y']], $data['parsed']);
        self::assertSame('user-tok', $h->handler->last->getAttribute(Attributes::OPENED)->userId);
    }

    public function testNonJsonErrorBodyIsSealedAsString(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->handler->respond = static fn () => new Response(500, ['content-type' => 'text/html'], '<h1>Oops</h1>');
        $result = $h->sealed('tok', $binding, 'POST', '/api/v1/notes', ['a' => 1]);
        self::assertSame('<h1>Oops</h1>', $h->open($binding, $result['sealed'], $result['response'])->data());
        self::assertSame(500, $h->open($binding, $result['sealed'], $result['response'])->status());

        $h->handler->respond = static fn () => new Response(204);
        $result = $h->sealed('tok', $binding, 'DELETE', '/api/v1/notes/7', ['reason' => ' r ']);
        self::assertSame(200, $result['response']->getStatusCode());
        self::assertSame(204, $h->open($binding, $result['sealed'], $result['response'])->status());
        self::assertNull($h->open($binding, $result['sealed'], $result['response'])->data());
        self::assertSame(['reason' => 'r'], $h->handler->last->getParsedBody());
    }

    public function testReplayIsRefused(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $request = $h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $sealed->payload]);
        self::assertSame(200, $h->send($request)->getStatusCode());
        $calls = $h->handler->calls;
        $replayed = $h->send($request);
        self::assertSame(409, $replayed->getStatusCode());
        self::assertSame('replayed', Harness::errorCode($replayed));
        self::assertSame($calls, $h->handler->calls, 'host action must not run');
        $event = $h->listener->last();
        self::assertSame('replayed', $event->type->value);
        self::assertSame('high', $event->severity->value);
        self::assertSame('tok', $event->context['session_id']);
        self::assertSame('/api/v1/notes', $event->context['path']);

        // The same nonce in another session scope does not collide.
        $binding2 = $h->login('tok2')['binding'];
        $other = RequestSealer::seal($binding2, Harness::NOW, 'GET', '/api/v1/notes', '', null, null, null, null, $sealed->nonce);
        self::assertSame(200, $h->send($h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok2', 'x-sealcomms-proof' => $other->payload]))->getStatusCode());
    }

    public function testMissingSessionAndPlainRequests(): void
    {
        $h = new Harness();
        $noSession = $h->send($h->request('GET', '/api/v1/notes'));
        self::assertSame(401, $noSession->getStatusCode());
        self::assertSame('missing_key', Harness::errorCode($noSession));

        $binding = $h->login('tok')['binding'];
        $auth = ['authorization' => 'Bearer tok'];
        self::assertSame('missing_proof', Harness::errorCode($h->send($h->request('GET', '/api/v1/notes', $auth))));
        $plain = $h->send($h->request('POST', '/api/v1/notes', $auth + ['content-type' => 'application/json'], '{"title":"x"}'));
        self::assertSame(400, $plain->getStatusCode());
        self::assertSame('plain_body', Harness::errorCode($plain));
        self::assertSame('plain_body', Harness::errorCode($h->send($h->request('POST', '/api/v1/notes', $auth + ['content-type' => 'application/x-www-form-urlencoded'], 'a=1'))));
        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $withBody = $h->request('GET', '/api/v1/notes', $auth + ['x-sealcomms-proof' => $sealed->payload, 'content-type' => 'text/plain'], 'clear text');
        self::assertSame('plain_body', Harness::errorCode($h->send($withBody)));
        self::assertSame(0, $h->handler->calls - 1, 'only the login reached the host');
    }

    public function testWindowAndTampering(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $skewed = $h->sealed('tok', $binding, 'GET', '/api/v1/notes', null, [], Harness::NOW - 300);
        self::assertSame('window_expired', Harness::errorCode($skewed['response']));
        $body = Harness::json($skewed['response']);
        self::assertSame(gmdate('Y-m-d\TH:i:s\Z', Harness::NOW), $body['sealcomms_error']['server_time']);

        $previous = $h->sealed('tok', $binding, 'GET', '/api/v1/notes', null, [], Harness::NOW - 60);
        self::assertSame(200, $previous['response']->getStatusCode());

        $sealed = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes');
        $raw = base64_decode($sealed->payload);
        $raw[30] = chr(ord($raw[30]) ^ 1);
        $tampered = $h->send($h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => base64_encode($raw)]));
        self::assertSame('invalid_payload', Harness::errorCode($tampered));
        self::assertSame('decrypt_failed', $h->listener->last()->type->value);

        $otherRoute = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/other');
        self::assertSame('route_mismatch', Harness::errorCode($h->send($h->request('GET', '/api/v1/notes', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $otherRoute->payload]))));
        $otherQuery = RequestSealer::seal($binding, Harness::NOW, 'GET', '/api/v1/notes', 'page=1');
        self::assertSame('route_mismatch', Harness::errorCode($h->send($h->request('GET', '/api/v1/notes?page=2', ['authorization' => 'Bearer tok', 'x-sealcomms-proof' => $otherQuery->payload]))));
    }

    public function testSkewProbeCanBeDisabled(): void
    {
        $h = new Harness(['skew_probe_minutes' => '1']);
        $binding = $h->login('tok')['binding'];
        self::assertSame('invalid_payload', Harness::errorCode($h->sealed('tok', $binding, 'GET', '/api/v1/notes', null, [], Harness::NOW - 300)['response']));
    }

    public function testStoreFailureFailsClosedAndRecovers(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->store->setFailing(true);
        $failed = $h->sealed('tok', $binding, 'GET', '/api/v1/notes');
        self::assertSame(503, $failed['response']->getStatusCode());
        self::assertSame('replay_store_unavailable', Harness::errorCode($failed['response']));
        self::assertSame('replay_store_unavailable:raise', $h->listener->types()[count($h->listener->types()) - 1]);
        self::assertSame('critical', $h->listener->last()->severity->value);
        self::assertSame('replay_store_unavailable', Harness::errorCode($h->send($h->request('POST', '/sealcomms/handshake'))));

        $h->store->setFailing(false);
        self::assertSame(200, $h->sealed('tok', $binding, 'GET', '/api/v1/notes')['response']->getStatusCode());
        self::assertSame('replay_store_unavailable:clear', $h->listener->types()[count($h->listener->types()) - 1]);
        $count = count($h->listener->events);
        $h->sealed('tok', $binding, 'GET', '/api/v1/notes');
        self::assertCount($count, $h->listener->events, 'clear is sent once');
    }

    public function testDisabledPassesThroughAndHandshakeIsNotEnabled(): void
    {
        $h = new Harness(['enabled' => 'false']);
        $response = $h->send($h->request('POST', '/api/v1/notes', ['content-type' => 'application/json'], '{"title":"x"}'));
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['title' => 'x'], json_decode((string) $h->handler->last->getBody(), true));
        $handshake = $h->send($h->request('POST', '/sealcomms/handshake'));
        self::assertSame(404, $handshake->getStatusCode());
        self::assertSame('not_enabled', Harness::errorCode($handshake));
        self::assertSame([], $h->listener->types());
    }

    public function testDefaultOnFlagInProduction(): void
    {
        $h = new Harness(['enabled' => 'false'], true, null, [], true);
        // Production with an in-memory store is misconfigured, but encryption stays ON.
        self::assertTrue($h->config->enabled);
        self::assertSame('production_disable_attempt', $h->listener->events[0]->type->value);
        self::assertSame('critical', $h->listener->events[0]->severity->value);
        $response = $h->send($h->request('POST', '/api/v1/notes', ['content-type' => 'application/json'], '{"title":"x"}'));
        self::assertSame(503, $response->getStatusCode());
        self::assertSame(0, $h->handler->calls);

        $again = new Harness(['enabled' => 'false'], true, null, [], true, $h->incidentState);
        self::assertSame([], array_filter($again->listener->types(), static fn ($t) => $t === 'production_disable_attempt'), 'once per process');
    }

    public function testMisconfiguredAnswers503Everywhere(): void
    {
        $h = new Harness(['transport_key' => 'short']);
        $protected = $h->send($h->request('GET', '/api/v1/notes'));
        self::assertSame(503, $protected->getStatusCode());
        self::assertSame('misconfigured', Harness::errorCode($protected));
        self::assertSame('misconfigured:raise', $h->listener->types()[0]);
        self::assertSame('misconfigured', Harness::errorCode($h->send($h->request('POST', '/sealcomms/handshake'))));
        self::assertSame(200, $h->send($h->request('GET', '/sealcomms/details'))->getStatusCode());
        self::assertSame(200, $h->send($h->request('GET', '/api/v1/public/ping'))->getStatusCode(), 'excluded routes are untouched');

        $noStore = new Harness([], false, null, [], false);
        self::assertSame('misconfigured', $noStore->details()['sealcomms']['state']);
    }

    public function testExcludedRoutesByPathAndName(): void
    {
        $h = new Harness([], false, null, ['route_name_resolver' => static fn (ServerRequestInterface $r) => $r->getUri()->getPath() === '/hooks/stripe' ? 'webhooks.stripe' : null]);
        self::assertSame(200, $h->send($h->request('POST', '/api/v1/public/contact', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode());
        self::assertSame(200, $h->send($h->request('POST', '/hooks/stripe', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode());
        self::assertSame(401, $h->send($h->request('POST', '/hooks/other', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode());
    }

    public function testUnsupportedDirectFileResponse(): void
    {
        $h = new Harness();
        $binding = $h->login('tok')['binding'];
        $h->handler->respond = static fn () => new Response(200, ['x-accel-redirect' => '/protected/file.pdf']);
        $result = $h->sealed('tok', $binding, 'GET', '/api/v1/files/1');
        self::assertSame(500, $result['response']->getStatusCode());
        self::assertSame('unsupported_response', Harness::errorCode($result['response']));
    }

    public function testHandshakeRateLimit(): void
    {
        $h = new Harness(['handshake_per_minute' => 2]);
        $h->handshake();
        $h->handshake();
        $limited = $h->send($h->request('POST', '/sealcomms/handshake'));
        self::assertSame(429, $limited->getStatusCode());
        self::assertSame('rate_limited', Harness::errorCode($limited));
        self::assertSame('handshake_rate_limited', $h->listener->last()->type->value);
        $h->handshake('198.51.100.7');
        $h->clock->advance(60);
        $h->handshake();
    }

    public function testSigningKeyRotationKeepsSessions(): void
    {
        $announce = new Harness(['signing_next_key' => Keys::signingNext()]);
        $details = $announce->details();
        self::assertSame([Keys::signingCurrentPublic(), Keys::signingNextPublic()], $details['sealcomms']['signing_keys']);
        $before = DetailsDecider::decide($details, [Keys::signingCurrentPublic(), Keys::signingNextPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame('318550cabb36a258', $before->signingKeyId);
        $snapshot = new SessionSnapshot('secure', (string) $before->keyId);

        $promoted = new Harness(['signing_key' => Keys::signingNext(), 'signing_previous_public_key' => Keys::signingCurrentPublic()]);
        $details = $promoted->details();
        self::assertSame([Keys::signingNextPublic(), Keys::signingCurrentPublic()], $details['sealcomms']['signing_keys']);
        $after = DetailsDecider::decide($details, [Keys::signingCurrentPublic(), Keys::signingNextPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertTrue($after->verified);
        self::assertSame('4c67a033b42414eb', $after->signingKeyId);
        self::assertFalse($snapshot->endsSession($after));
        $oldClient = DetailsDecider::decide($details, [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertSame('details_signature', $oldClient->incident);
        self::assertSame('ok', HandshakeVerifier::verify($promoted->handshake(), [Keys::signingCurrentPublic(), Keys::signingNextPublic()], Harness::AUDIENCE, Harness::NOW)->result);

        $sameKeys = new Harness(['signing_key' => Keys::signingCurrent(), 'signing_next_key' => Keys::signingCurrent()]);
        self::assertSame('misconfigured', $sameKeys->details()['sealcomms']['state']);
    }

    public function testTransportKeyRotationIsAStateChange(): void
    {
        $old = new Harness();
        $snapshot = new SessionSnapshot('secure', (string) DetailsDecider::decide($old->details(), [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW)->keyId);
        $rotated = new Harness(['transport_key' => base64_encode(random_bytes(32))]);
        $decision = DetailsDecider::decide($rotated->details(), [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW);
        self::assertTrue($snapshot->endsSession($decision));
        $disabled = new Harness(['enabled' => 'no']);
        self::assertTrue($snapshot->endsSession(DetailsDecider::decide($disabled->details(), [Keys::signingCurrentPublic()], Harness::AUDIENCE, Harness::NOW)));
    }

    public function testRequestInputCanUseMountPath(): void
    {
        $h = new Harness(['api_mount' => '/api', 'handshake_routes' => ['/v1/auth/login'], 'excluded_routes' => ['/public/**'], 'published_exclusions' => ['/public/**']]);
        $h->prefix = '/api';
        self::assertSame('/api', $h->config->mountPath);
        self::assertSame('secure', $h->details()['sealcomms']['state']);
        self::assertSame(['/public/**'], $h->details()['sealcomms']['excluded_routes']);
        self::assertSame(200, $h->login('tok')['response']->getStatusCode());
        // Lists are relative to api_mount: /api/public/x is excluded, /public/x (outside the mount) is not.
        self::assertSame(200, $h->send($h->request('POST', '/api/public/x', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode());
        self::assertSame(401, $h->send($h->request('POST', '/public/x', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode());
        self::assertSame(401, $h->send($h->request('POST', '/apix/public/x', ['content-type' => 'application/json'], '{"a":1}'))->getStatusCode(), 'segment boundary');
        // Mechanism endpoints are relative to the mount too.
        self::assertSame(401, $h->send($h->request('GET', '/sealcomms/details'))->getStatusCode());
        self::assertSame('/', $h->config->relativePath('/api'));
        self::assertNull($h->config->relativePath('/other'));
        $legacy = new Harness(['mount_path' => '/api']);
        self::assertSame('/api', $legacy->config->mountPath, 'mount_path stays an alias');
    }

    public function testHandshakeServerTimeOption(): void
    {
        $off = new Harness(['handshake_server_time' => 'false']);
        self::assertFalse($off->config->handshakeServerTime);
        $login = $off->login('tok');
        self::assertArrayNotHasKey('server_time', $off->open($login['binding'], $login['sealed'], $login['response'])->data());

        $override = new Harness([], false, null, ['handshake_server_time' => false]);
        $login = $override->login('tok');
        self::assertArrayNotHasKey('server_time', $override->open($login['binding'], $login['sealed'], $login['response'])->data());

        self::assertTrue((new Harness())->config->handshakeServerTime);
    }
}
