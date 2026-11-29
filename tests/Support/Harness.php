<?php

declare(strict_types=1);

namespace Sealcomms\Tests\Support;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Client\OpenedResponse;
use Sealcomms\Client\RequestSealer;
use Sealcomms\Client\ResponseOpener;
use Sealcomms\Client\SealedRequest;
use Sealcomms\Config\Config;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Envelope\BodyDescriptor;
use Sealcomms\Http\Attributes;
use Sealcomms\Http\SealcommsMiddleware;
use Sealcomms\Incident\IncidentStateStore;
use Sealcomms\Incident\InMemoryIncidentStateStore;
use Sealcomms\Incident\ListenerDispatcher;
use Sealcomms\Server\SealcommsServer;
use Sealcomms\Store\InMemoryNonceStore;
use Sealcomms\Store\NonceStore;
use Sealcomms\Time\FrozenClock;

/**
 * Drives the PSR-15 middleware like a browser client would.
 */
final class Harness
{
    public const AUDIENCE = 'app.example.test';
    public const NOW = 1795955696;
    public const LOGIN = '/api/v1/auth/login';

    public FrozenClock $clock;
    public NonceStore $store;
    public MemorySessions $sessions;
    public RecordingListener $listener;
    public EchoHandler $handler;
    public Psr17Factory $factory;
    public Config $config;
    public SealcommsServer $server;
    public SealcommsMiddleware $middleware;
    public IncidentStateStore $incidentState;

    /** API mount prefix used for the mechanism endpoints in requests. */
    public string $prefix = '';

    /**
     * @param array<string, mixed> $config overrides of the default test configuration
     * @param array<string, mixed> $options middleware options
     */
    public function __construct(array $config = [], bool $production = false, ?NonceStore $store = null, array $options = [], bool $withStore = true, ?IncidentStateStore $incidentState = null)
    {
        $this->clock = new FrozenClock(self::NOW);
        $this->incidentState = $incidentState ?? new InMemoryIncidentStateStore($this->clock);
        $this->store = $store ?? new InMemoryNonceStore($this->clock);
        $this->sessions = new MemorySessions();
        $this->listener = new RecordingListener();
        $this->handler = new EchoHandler();
        $this->factory = new Psr17Factory();
        $this->config = Config::fromArray($config + [
            'transport_key' => Keys::transport(),
            'signing_key' => Keys::signingCurrent(),
            'require_shared_store' => 'false',
            'handshake_routes' => [self::LOGIN, '/api/v1/auth/password-reset'],
            'excluded_routes' => ['/api/v1/public/**', 'webhooks.*'],
        ], $production);
        $this->server = new SealcommsServer(
            $this->config,
            $withStore ? $this->store : null,
            $this->sessions,
            new ListenerDispatcher($this->listener),
            $this->clock,
            null,
            null,
            null,
            null,
            $this->incidentState,
        );
        $this->middleware = new SealcommsMiddleware($this->server, $this->factory, $this->factory, $this->factory, $options);
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed> $server
     */
    public function request(string $method, string $target, array $headers = [], ?string $body = null, array $server = []): ServerRequestInterface
    {
        $request = $this->factory->createServerRequest($method, 'https://' . self::AUDIENCE . $target, $server + [
            'REMOTE_ADDR' => '203.0.113.5',
            'REQUEST_URI' => $target,
        ]);
        $request = $request->withHeader('host', self::AUDIENCE);
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }
        if ($body !== null) {
            $request = $request->withBody($this->factory->createStream($body));
        }
        parse_str((string) parse_url($target, PHP_URL_QUERY), $query);

        return $request->withQueryParams($query);
    }

    public function send(ServerRequestInterface $request): ResponseInterface
    {
        return $this->middleware->process($request, $this->handler);
    }

    /**
     * @return array<string, mixed>
     */
    public static function json(ResponseInterface $response): array
    {
        $body = $response->getBody();
        $body->rewind();

        return json_decode((string) $body, true, 512, JSON_THROW_ON_ERROR);
    }

    public static function errorCode(ResponseInterface $response): ?string
    {
        $body = $response->getBody();
        $body->rewind();
        $data = json_decode((string) $body, true);

        return is_array($data) ? ($data['sealcomms_error']['code'] ?? null) : null;
    }

    /**
     * @return array<string, mixed>
     */
    public function details(): array
    {
        return self::json($this->send($this->request('GET', $this->prefix . '/sealcomms/details')));
    }

    /**
     * @return array<string, mixed> the "handshake" object
     */
    public function handshake(?string $ip = null): array
    {
        $server = $ip !== null ? ['REMOTE_ADDR' => $ip] : [];
        $response = $this->send($this->request('POST', $this->prefix . '/sealcomms/handshake', [], null, $server));
        if ($response->getStatusCode() !== 200) {
            throw new \RuntimeException('handshake failed: ' . $response->getStatusCode() . ' ' . self::errorCode($response));
        }

        return self::json($response)['handshake'];
    }

    /**
     * Full login: handshake, binding derivation, sealed login with the handshake carrier.
     *
     * @return array{binding: string, response: ResponseInterface, sealed: SealedRequest}
     */
    public function login(string $token, mixed $data = ['email' => 'user@example.test', 'password' => ' secret ']): array
    {
        $handshake = $this->handshake();
        $pair = sodium_crypto_box_keypair();
        $clientSecret = sodium_crypto_box_secretkey($pair);
        $clientPublic = sodium_crypto_box_publickey($pair);
        $binding = Kdf::binding($clientSecret, Base64::decode($handshake['public_key']), false);
        $sealed = RequestSealer::seal($binding, $this->clock->now()->getTimestamp(), 'POST', self::LOGIN, '', $data);
        $sessions = $this->sessions;
        $previous = $this->handler->respond;
        $this->handler->respond = static function (ServerRequestInterface $request) use ($sessions, $token): ResponseInterface {
            $sessions->attach($token, $request->getAttribute(Attributes::BINDING), $request->getAttribute(Attributes::BFF_CLIENT));

            return new Response(200, ['content-type' => 'application/json'], json_encode(['token' => $token, 'input' => $request->getParsedBody()]));
        };
        $body = json_encode([
            'handshake' => ['id' => $handshake['id'], 'public_key' => Base64::encode($clientPublic)],
            'request' => $sealed->payload,
        ]);
        $response = $this->send($this->request('POST', self::LOGIN, ['content-type' => 'application/json'], $body));
        $this->handler->respond = $previous;

        return ['binding' => $binding, 'response' => $response, 'sealed' => $sealed];
    }

    /**
     * Sends a sealed JSON-body or proof-header request for a session.
     *
     * @param array<string, string> $headers
     *
     * @return array{sealed: SealedRequest, response: ResponseInterface}
     */
    public function sealed(string $token, string $binding, string $method, string $target, mixed $data = null, array $headers = [], ?int $clientNow = null, ?int $segment = null): array
    {
        [$path, $query] = array_pad(explode('?', $target, 2), 2, '');
        $sealed = RequestSealer::seal($binding, $clientNow ?? $this->clock->now()->getTimestamp(), $method, $path, $query, $data, $segment);
        $headers += ['authorization' => 'Bearer ' . $token];
        if (in_array(strtoupper($method), ['GET', 'HEAD', 'DELETE'], true)) {
            $request = $this->request($method, $target, $headers + ['x-sealcomms-proof' => $sealed->payload]);
        } else {
            $request = $this->request($method, $target, $headers + ['content-type' => 'application/json'], json_encode(['request' => $sealed->payload]));
        }

        return ['sealed' => $sealed, 'response' => $this->send($request)];
    }

    public function open(string $binding, SealedRequest $sealed, ResponseInterface $response): OpenedResponse
    {
        return ResponseOpener::open(
            $binding,
            self::json($response)['response'],
            $this->clock->now()->getTimestamp(),
            $sealed->nonceBase64(),
            $sealed->envelope->method,
            $sealed->envelope->path,
            $response->getStatusCode(),
        );
    }

    /**
     * Raw sealed body upload (SPEC 9.3).
     *
     * @return array{sealed: SealedRequest, response: ResponseInterface}
     */
    public function rawUpload(string $token, string $binding, string $method, string $path, string $content, mixed $data = null): array
    {
        $prefix = random_bytes(16);
        $sealed = RequestSealer::seal($binding, $this->clock->now()->getTimestamp(), $method, $path, '', $data, null, null, new BodyDescriptor($prefix, strlen($content), 'text/plain;charset=utf-8'));
        $wire = RequestSealer::sealFile($sealed->minuteKey, $prefix, $content);
        $request = $this->request($method, $path, [
            'authorization' => 'Bearer ' . $token,
            'x-sealcomms-proof' => $sealed->payload,
            'content-type' => 'application/octet-stream',
        ], $wire);

        return ['sealed' => $sealed, 'response' => $this->send($request)];
    }
}
