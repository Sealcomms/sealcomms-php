<?php

declare(strict_types=1);

namespace Sealcomms\Http;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\UploadedFileFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sealcomms\Config\TransportState;
use Sealcomms\Crypto\Kdf;
use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\RoutePattern;
use Sealcomms\Server\Carrier;
use Sealcomms\Server\CarrierSelector;
use Sealcomms\Server\EnvelopeCheck;
use Sealcomms\Server\HandshakeStore;
use Sealcomms\Server\IncidentContext;
use Sealcomms\Server\OpenedRequest;
use Sealcomms\Server\PayloadOpener;
use Sealcomms\Server\PlainResponse;
use Sealcomms\Server\ResponseBody;
use Sealcomms\Server\RouteBinding;
use Sealcomms\Server\RouteRequest;
use Sealcomms\Server\SealcommsServer;
use Sealcomms\Server\StorageObjectMissing;
use Sealcomms\Server\TempFiles;
use Sealcomms\Server\UploadDecryptor;
use Sealcomms\Store\NonceStoreException;
use Sealcomms\Time\TimeFormat;

/**
 * PSR-15 middleware applying the pipeline of SPEC 7.1 to every protected route,
 * and serving the details, handshake and incident endpoints of SPEC 5.1-5.4.
 *
 * Options:
 * - serve_endpoints (bool, true): answer the four endpoints here.
 * - route_name_resolver (callable(ServerRequestInterface): ?string, null): route names for patterns and incidents.
 * - handshake_server_time (bool): overrides the config key of the same name (default true): add "server_time"
 *   to a 2xx JSON-object response of a handshake route that lacks it. "inject_login_server_time" is a deprecated alias.
 * - use_request_uri (bool, true): read the raw path and query from REQUEST_URI when present.
 * - temp_dir (string|null): directory for decrypted uploads.
 */
final class SealcommsMiddleware implements MiddlewareInterface
{
    private const DIRECT_FILE_HEADERS = ['x-accel-redirect', 'x-sendfile', 'x-lighttpd-send-file', 'x-lighttpd-send-file2'];
    private const DROPPED_RESPONSE_HEADERS = ['content-type', 'content-length', 'content-encoding', 'transfer-encoding'];
    private const DROPPED_DOWNLOAD_HEADERS = ['content-disposition', 'content-range', 'accept-ranges', 'etag', 'last-modified'];
    private const ROUTE_HEADERS = [Protocol::HEADER_PROOF, Protocol::HEADER_NONCE, Protocol::HEADER_CLIENT, Protocol::HEADER_ROUTE, Protocol::HEADER_ROUTE_SIGNATURE];

    private readonly UploadDecryptor $uploads;
    /** @var callable|null */
    private $routeNameResolver;
    private readonly bool $serveEndpoints;
    private readonly bool $injectServerTime;
    private readonly bool $useRequestUri;
    private readonly ?string $tempDir;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(
        private readonly SealcommsServer $server,
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        UploadedFileFactoryInterface $uploadedFiles,
        array $options = [],
    ) {
        $this->uploads = new UploadDecryptor($streams, $uploadedFiles);
        $this->routeNameResolver = $options['route_name_resolver'] ?? null;
        $this->serveEndpoints = (bool) ($options['serve_endpoints'] ?? true);
        $this->injectServerTime = (bool) ($options['handshake_server_time'] ?? $options['inject_login_server_time'] ?? $server->config->handshakeServerTime);
        $this->useRequestUri = (bool) ($options['use_request_uri'] ?? true);
        $this->tempDir = isset($options['temp_dir']) && is_string($options['temp_dir']) ? $options['temp_dir'] : null;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $config = $this->server->config;
        [$rawPath, $rawQuery] = RequestTarget::of($request, $this->useRequestUri);
        $appPath = $this->appPath($rawPath);
        $routeName = $this->routeName($request);
        $method = strtoupper($request->getMethod());
        $endpoints = $config->endpoints;

        $endpoint = array_search($appPath, $endpoints, true);
        if ($endpoint === 'details' || $endpoint === 'handshake' || $endpoint === 'client_incidents') {
            if ($this->serveEndpoints) {
                $served = $this->serveEndpoint($endpoint, $method, $request, $rawPath);
                if ($served !== null) {
                    return $served;
                }
            }

            return $handler->handle($request);
        }
        if (!$this->server->enabled()) {
            return $handler->handle($request);
        }
        $context = new IncidentContext(
            $config->trustedProxies->clientIp($request),
            $method,
            PathNormalizer::normalize($rawPath),
            $routeName,
        );
        // Over-long paths are refused before any exclusion matching, so they are never treated as excluded.
        if (!RoutePattern::withinLimits(PathNormalizer::normalize($rawPath), true) || ($routeName !== null && !RoutePattern::withinLimits($routeName, false))) {
            $short = new IncidentContext($context->ip, $method, substr(PathNormalizer::normalize($rawPath), 0, 256), $routeName === null ? null : substr($routeName, 0, 256));

            return $this->error(SealcommsException::of(ErrorCode::RouteTooLong), $short);
        }
        if ($config->excludedRoutes->matches($appPath, $routeName)) {
            return $handler->handle($request);
        }
        if ($this->server->state() === TransportState::Misconfigured) {
            return $this->error(SealcommsException::of(ErrorCode::Misconfigured), $context);
        }

        if (UploadDecryptor::exceedsPostMaxSize($request->getServerParams())) {
            return $this->error(SealcommsException::of(ErrorCode::PayloadTooLarge, 'post_max_size'), $context);
        }
        $temp = new TempFiles($this->tempDir);
        try {
            return $this->protect($request, $handler, $rawPath, $rawQuery, $appPath, $routeName, $context, $temp);
        } catch (SealcommsException $e) {
            return $this->error($e, $context);
        } finally {
            $temp->cleanup();
        }
    }

    private function protect(
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
        string $rawPath,
        string $rawQuery,
        string $appPath,
        ?string $routeName,
        IncidentContext &$context,
        TempFiles $temp,
    ): ResponseInterface {
        $config = $this->server->config;
        $handshakeRoute = $config->handshakeRoutes->matches($appPath, $routeName);
        $json = CarrierSelector::readJson($request);
        $session = null;

        if ($handshakeRoute) {
            $hs = is_array($json) ? ($json['handshake'] ?? null) : null;
            $id = is_array($hs) ? ($hs['id'] ?? null) : null;
            if (!is_string($id) || $id === '') {
                throw SealcommsException::of(ErrorCode::HandshakeRequired, 'handshake id');
            }
            $secret = $this->server->handshakes->consume($id);
            try {
                if (!array_key_exists('public_key', $hs) || $hs['public_key'] === null || $hs['public_key'] === '') {
                    throw SealcommsException::of(ErrorCode::HandshakeRequired, 'client public key');
                }
                $clientPublic = Base64::decodeLength($hs['public_key'], SODIUM_CRYPTO_BOX_PUBLICKEYBYTES);
                if ($clientPublic === null) {
                    throw SealcommsException::of(ErrorCode::HandshakeInvalid, 'client public key');
                }
                $binding = Kdf::binding($secret, $clientPublic, true);
            } finally {
                sodium_memzero($secret);
            }
            $scope = HandshakeStore::scope($id);
        } else {
            $session = $this->server->sessions->resolve($request);
            if ($session === null || strlen($session->binding) !== 32) {
                throw SealcommsException::of(ErrorCode::MissingKey);
            }
            $binding = $session->binding;
            $scope = 's:' . $session->sessionId;
            $context = $context->with($session->sessionId, $session->userId);
        }

        if (strtoupper($request->getMethod()) === 'HEAD') {
            throw SealcommsException::of(ErrorCode::UnsupportedMethod);
        }
        $carrier = CarrierSelector::select($request, $json, $handshakeRoute);
        $opened = PayloadOpener::open($binding, $carrier->payload, $this->server->now(), $config->skewProbeMinutes);
        $context = $context->with(minute: $opened->minute);
        $envelope = $opened->envelope;
        $method = strtoupper($request->getMethod());

        $bffClient = RouteBinding::check(
            $opened,
            new RouteRequest($method, $rawPath, $rawQuery, $this->routeHeaders($request)),
            $config->bffSecrets,
            $config->requireRouteSignature,
            $this->server->now(),
            $config->bffRoutes,
            $session !== null,
            $session?->bffClient,
        );
        $viaBff = $bffClient !== null;

        $bodyless = in_array($method, ['GET', 'HEAD', 'DELETE'], true);
        $raw = $carrier->kind === Carrier::PROOF && $carrier->hasBody;
        if ($raw && $bodyless) {
            throw SealcommsException::of(ErrorCode::PlainBody, 'body on a bodyless method');
        }
        EnvelopeCheck::check(match (true) {
            $carrier->kind === Carrier::MULTIPART => EnvelopeCheck::MULTIPART,
            $carrier->kind === Carrier::JSON => EnvelopeCheck::JSON_BODY,
            $raw => EnvelopeCheck::PROOF_WITH_BODY,
            default => EnvelopeCheck::PROOF,
        }, $envelope, $carrier->kind === Carrier::MULTIPART ? array_map('strval', array_keys($request->getUploadedFiles())) : []);

        if ($this->server->replay === null) {
            throw SealcommsException::of(ErrorCode::Misconfigured);
        }
        $this->server->replay->register($scope, $opened->minute, $opened->nonce);

        $openedRequest = new OpenedRequest($opened, $binding, $scope, $handshakeRoute, $session?->sessionId, $session?->userId, $viaBff);
        $request = $this->applyInput($request, $carrier, $openedRequest, $bodyless && $method !== 'DELETE', $temp);
        $request = $request
            ->withAttribute(Attributes::OPENED, $openedRequest)
            ->withAttribute(Attributes::HANDSHAKE_ROUTE, $handshakeRoute)
            ->withAttribute(Attributes::VIA_BFF, $viaBff)
            ->withAttribute(Attributes::BFF_CLIENT, $bffClient);
        if ($handshakeRoute) {
            $request = $request->withAttribute(Attributes::BINDING, $binding);
        }
        if ($session !== null) {
            $request = $request->withAttribute(Attributes::SESSION_ID, $session->sessionId);
        }

        if (!$handshakeRoute && $this->appPath($rawPath) === $config->endpoints['incidents'] && $session !== null) {
            [$status, $data] = $this->server->clientIncidents->session($opened->data(), $session->sessionId, $context);

            return $this->sealedJson($openedRequest, $status, Json::encode($data), [], []);
        }

        $response = $handler->handle($request);

        return $this->seal($response, $openedRequest, $context);
    }

    private function applyInput(ServerRequestInterface $request, Carrier $carrier, OpenedRequest $opened, bool $ignoreData, TempFiles $temp): ServerRequestInterface
    {
        $config = $this->server->config;
        foreach (self::ROUTE_HEADERS as $header) {
            $request = $request->withoutHeader($header);
        }
        $data = $ignoreData ? null : $this->server->normalizer->normalize($opened->payload->data(), $config->passwordFields);
        $parsed = is_array($data) ? $data : null;

        if ($carrier->kind === Carrier::MULTIPART) {
            $files = $this->uploads->openParts($opened->payload->envelope['files'] ?? null, $request->getUploadedFiles(), $opened->payload->minuteKey, $temp);

            return $request->withParsedBody($parsed)->withUploadedFiles($files);
        }
        if ($carrier->kind === Carrier::PROOF && $carrier->hasBody) {
            $path = $this->uploads->openBody($opened->payload->envelope['body'], $request->getBody(), $opened->payload->minuteKey, $temp);

            // The plaintext takes the original media type and is never parsed as JSON by the mechanism.
            return $request
                ->withBody($this->streams->createStreamFromFile($path, 'r'))
                ->withHeader('content-length', (string) filesize($path))
                ->withHeader('content-type', (string) $opened->payload->envelope['body']['type'])
                ->withParsedBody($parsed);
        }
        if ($carrier->kind === Carrier::JSON) {
            $text = Json::encode($data);

            return $request
                ->withBody($this->streams->createStream($text))
                ->withHeader('content-length', (string) strlen($text))
                ->withParsedBody($parsed);
        }

        return $request->withParsedBody($parsed);
    }

    private function seal(ResponseInterface $response, OpenedRequest $opened, IncidentContext $context): ResponseInterface
    {
        foreach (self::DIRECT_FILE_HEADERS as $header) {
            if ($response->hasHeader($header)) {
                return $this->error(SealcommsException::of(ErrorCode::UnsupportedResponse, 'direct file serving'), $context);
            }
        }
        $status = $response->getStatusCode();
        try {
            $download = $this->server->inspector->inspect($response);
            if ($download !== null) {
                [$sealedHeaders, $wire] = $this->splitHeaders($response, self::DROPPED_DOWNLOAD_HEADERS);
                $segment = $this->server->sealer->sealSegment($opened, $download, $sealedHeaders);
                $out = $this->responses->createResponse(200);
                foreach ($wire as $name => $values) {
                    $out = $out->withHeader($name, $values);
                }

                return $out
                    ->withHeader('content-type', 'application/octet-stream')
                    ->withHeader('content-length', (string) strlen($segment['body']))
                    ->withHeader('cache-control', 'no-store')
                    ->withHeader(Protocol::HEADER_ENVELOPE, $segment['envelope'])
                    ->withBody($this->streams->createStream($segment['body']));
            }
        } catch (StorageObjectMissing) {
            return $this->sealedJson($opened, 404, 'null', [], []);
        }

        $body = $response->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
        }
        $text = $body->getContents();
        $dataJson = ResponseBody::dataJson($response->getHeaderLine('content-type'), $text);
        if ($opened->handshakeRoute && $this->injectServerTime && $status >= 200 && $status < 300) {
            $dataJson = $this->withServerTime($dataJson);
        }
        [$sealedHeaders, $wire] = $this->splitHeaders($response, []);

        return $this->sealedJson($opened, $status, $dataJson, $wire, $sealedHeaders);
    }

    /**
     * Moves the allowlisted host headers (response_headers) into the envelope and keeps the others on the wire,
     * minus the content and transfer headers and $dropped.
     *
     * @param list<string> $dropped
     *
     * @return array{0: array<string, string>, 1: array<string, list<string>>}
     */
    private function splitHeaders(ResponseInterface $response, array $dropped): array
    {
        $sealed = [];
        $wire = [];
        foreach ($response->getHeaders() as $name => $values) {
            $lower = strtolower((string) $name);
            if (in_array($lower, self::DROPPED_RESPONSE_HEADERS, true) || in_array($lower, $dropped, true)) {
                continue;
            }
            if (in_array($lower, $this->server->config->responseHeaders, true)) {
                $sealed[$lower] = implode(', ', $values);
            } else {
                $wire[$name] = $values;
            }
        }

        return [$sealed, $wire];
    }

    /**
     * @param array<string, list<string>> $headers wire headers
     * @param array<string, string> $sealedHeaders headers sealed into the envelope
     */
    private function sealedJson(OpenedRequest $opened, int $status, string $dataJson, array $headers, array $sealedHeaders): ResponseInterface
    {
        $payload = $this->server->sealer->sealJson($opened, $status, $dataJson, $sealedHeaders);
        $body = '{"response":' . Json::encode($payload) . '}';
        // Sealed JSON always travels as HTTP 200; the host status is authoritative inside the envelope.
        $out = $this->responses->createResponse(200);
        foreach ($headers as $name => $values) {
            $out = $out->withHeader($name, $values);
        }

        return $out
            ->withHeader('content-type', 'application/json')
            ->withHeader('content-length', (string) strlen($body))
            ->withHeader('cache-control', 'no-store')
            ->withBody($this->streams->createStream($body));
    }

    private function withServerTime(string $dataJson): string
    {
        if (!Json::isObjectText($dataJson)) {
            return $dataJson;
        }
        $data = json_decode($dataJson, false);
        if (!$data instanceof \stdClass || property_exists($data, 'server_time')) {
            return $dataJson;
        }
        $data->server_time = TimeFormat::format($this->server->now());

        return Json::encode($data);
    }

    private function serveEndpoint(string $endpoint, string $method, ServerRequestInterface $request, string $rawPath): ?ResponseInterface
    {
        $config = $this->server->config;
        $ip = $config->trustedProxies->clientIp($request);
        $context = new IncidentContext($ip, $method, PathNormalizer::normalize($rawPath), $this->routeName($request));
        try {
            if ($endpoint === 'details' && ($method === 'GET' || $method === 'HEAD')) {
                return $this->toPsr($this->server->details->respond($config->trustedProxies->audience($request)));
            }
            if ($endpoint === 'handshake' && $method === 'POST') {
                $answer = $this->server->handshakes->issue($config->trustedProxies->audience($request), $ip);

                return $this->toPsr(PlainResponse::json(200, $answer));
            }
            if ($endpoint === 'client_incidents' && $method === 'POST') {
                return $this->toPsr($this->server->clientIncidents->prelogin(CarrierSelector::readJson($request), $ip));
            }
        } catch (SealcommsException $e) {
            return $this->error($e, $context);
        } catch (NonceStoreException) {
            return $this->error(SealcommsException::of(ErrorCode::ReplayStoreUnavailable), $context);
        }

        return null;
    }

    private function error(SealcommsException $e, IncidentContext $context): ResponseInterface
    {
        return $this->toPsr($this->server->errors->respond($e, $context));
    }

    private function toPsr(PlainResponse $plain): ResponseInterface
    {
        $response = $this->responses->createResponse($plain->status);
        foreach ($plain->headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response
            ->withHeader('content-length', (string) strlen($plain->body))
            ->withBody($this->streams->createStream($plain->body));
    }

    /**
     * @return array<string, string>
     */
    private function routeHeaders(ServerRequestInterface $request): array
    {
        $out = [];
        foreach ([Protocol::HEADER_CLIENT, Protocol::HEADER_ROUTE, Protocol::HEADER_ROUTE_SIGNATURE] as $name) {
            if ($request->hasHeader($name)) {
                $out[$name] = $request->getHeaderLine($name);
            }
        }

        return $out;
    }

    private function appPath(string $rawPath): string
    {
        $path = PathNormalizer::normalize($rawPath);
        $mount = $this->server->config->mountPath;
        if ($mount !== '' && ($path === $mount || str_starts_with($path, $mount . '/'))) {
            $path = substr($path, strlen($mount));
        }

        return $path === '' ? '/' : $path;
    }

    private function routeName(ServerRequestInterface $request): ?string
    {
        if ($this->routeNameResolver === null) {
            return null;
        }
        $name = ($this->routeNameResolver)($request);

        return is_string($name) && $name !== '' ? $name : null;
    }
}
