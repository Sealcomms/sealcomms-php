<?php

declare(strict_types=1);

namespace Sealcomms\Bff;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\MessageInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Crypto\RouteSignature;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Server\ErrorResponder;
use Sealcomms\Server\PlainResponse;
use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\Protocol;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Time\SystemClock;

/**
 * Route signing for PHP BFFs (SPEC 10). Never opens or logs payloads.
 */
final class BffSigner
{
    private readonly ClockInterface $clock;
    private readonly bool $configured;

    public function __construct(
        private readonly string $clientId,
        #[\SensitiveParameter] private readonly string $secret,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
        $this->configured = preg_match(Protocol::BFF_CLIENT_ID_PATTERN, $clientId) === 1
            && strlen($secret) >= Protocol::BFF_SECRET_MIN_BYTES;
    }

    /**
     * @param array<string, mixed> $env SEALCOMMS_BFF_CLIENT_ID and SEALCOMMS_BFF_SECRET
     */
    public static function fromEnv(array $env, ?ClockInterface $clock = null): self
    {
        $id = $env['SEALCOMMS_BFF_CLIENT_ID'] ?? '';
        $secret = $env['SEALCOMMS_BFF_SECRET'] ?? '';

        return new self(is_string($id) ? trim($id) : '', is_string($secret) ? $secret : '', $clock);
    }

    public function isConfigured(): bool
    {
        return $this->configured;
    }

    public function clientId(): string
    {
        return $this->clientId;
    }

    /**
     * Base64 nonce of the sealed payload carried by a browser request, or null when there is none
     * or it does not decode. Use nonceOf() to tell the two apart.
     */
    public static function extractNonce(MessageInterface $request): ?string
    {
        try {
            return self::nonceOf($request);
        } catch (InvalidCarrierException) {
            return null;
        }
    }

    /**
     * Base64 nonce of the sealed payload, or null when the request carries no sealed payload
     * (excluded or plain routes: no route headers are added then).
     *
     * Order: x-sealcomms-proof, x-sealcomms-nonce for multipart, then the JSON body "request".
     *
     * @throws InvalidCarrierException a carrier is present but undecodable (bad base64, under 40 bytes,
     *                                 a nonce header that is not 24 bytes, multipart without x-sealcomms-nonce)
     */
    public static function nonceOf(MessageInterface $request): ?string
    {
        if ($request->hasHeader(Protocol::HEADER_PROOF)) {
            return self::nonceOfPayload($request->getHeaderLine(Protocol::HEADER_PROOF))
                ?? throw new InvalidCarrierException('sealcomms: undecodable proof header');
        }
        $type = strtolower(trim(explode(';', $request->getHeaderLine('content-type'))[0]));
        if ($type === 'multipart/form-data') {
            if ($request->hasHeader(Protocol::HEADER_NONCE)) {
                $raw = Base64::decodeLength(trim($request->getHeaderLine(Protocol::HEADER_NONCE)), Protocol::NONCE_BYTES);

                return $raw === null ? throw new InvalidCarrierException('sealcomms: nonce header is not 24 bytes') : Base64::encode($raw);
            }
            $fields = $request instanceof ServerRequestInterface ? $request->getParsedBody() : null;
            if (is_array($fields) && !is_string($fields['request'] ?? null)) {
                return null;
            }
            throw new InvalidCarrierException('sealcomms: multipart request without x-sealcomms-nonce');
        }
        if ($type === 'application/json' || str_ends_with($type, '+json')) {
            $body = null;
            if ($request instanceof ServerRequestInterface && is_array($request->getParsedBody())) {
                $body = $request->getParsedBody();
            } else {
                $stream = $request->getBody();
                if ($stream->isSeekable()) {
                    $stream->rewind();
                }
                $body = Json::decode((string) $stream);
                if ($stream->isSeekable()) {
                    $stream->rewind();
                }
            }
            if (is_array($body) && is_string($body['request'] ?? null)) {
                return self::nonceOfPayload($body['request'])
                    ?? throw new InvalidCarrierException('sealcomms: undecodable request payload');
            }
        }

        return null;
    }

    /**
     * The clear 400 invalid_payload answer (SPEC 5.6) for an undecodable carrier.
     */
    public function invalidPayloadResponse(): PlainResponse
    {
        return ErrorResponder::body(ErrorCode::InvalidPayload, $this->clock->now()->getTimestamp());
    }

    public static function nonceOfPayload(string $payload): ?string
    {
        $raw = Base64::decode($payload);
        if ($raw === null || strlen($raw) < Protocol::MIN_PAYLOAD_BYTES) {
            return null;
        }

        return Base64::encode(substr($raw, 0, Protocol::NONCE_BYTES));
    }

    /**
     * Route headers for one forwarded call (SPEC 6.10).
     *
     * @return array{x-sealcomms-client: string, x-sealcomms-route: string, x-sealcomms-route-signature: string}
     *
     * @throws BffMisconfiguredException
     */
    public function routeHeaders(string $browserMethod, string $browserPath, string $apiMethod, string $apiPath, string $nonceB64): array
    {
        if (!$this->configured) {
            throw new BffMisconfiguredException('sealcomms: BFF client id or secret invalid');
        }
        if (Base64::decodeLength($nonceB64, Protocol::NONCE_BYTES) === null) {
            throw new \InvalidArgumentException('nonce must be base64 of 24 bytes');
        }
        $route = RouteSignature::route($browserMethod, $browserPath);
        $minute = (string) intdiv($this->clock->now()->getTimestamp(), 60);
        $string = RouteSignature::stringToSign($this->clientId, $route, $apiMethod, PathNormalizer::normalize($apiPath), $minute, $nonceB64);

        return [
            Protocol::HEADER_CLIENT => $this->clientId,
            Protocol::HEADER_ROUTE => $route,
            Protocol::HEADER_ROUTE_SIGNATURE => RouteSignature::sign($this->secret, $string),
        ];
    }

    /**
     * Signs the outgoing API request for a browser request, overwriting any incoming route headers.
     * Without a nonce the API request is returned with route headers removed.
     * An undecodable carrier throws: answer invalidPayloadResponse() and do not call the API.
     *
     * @template T of RequestInterface
     *
     * @param T $apiRequest
     *
     * @return T
     *
     * @throws InvalidCarrierException
     * @throws BffMisconfiguredException
     */
    public function sign(RequestInterface $apiRequest, MessageInterface $browserRequest, string $browserMethod, string $browserPath): RequestInterface
    {
        $apiRequest = $apiRequest
            ->withoutHeader(Protocol::HEADER_CLIENT)
            ->withoutHeader(Protocol::HEADER_ROUTE)
            ->withoutHeader(Protocol::HEADER_ROUTE_SIGNATURE);
        $nonce = self::nonceOf($browserRequest);
        if ($nonce === null) {
            return $apiRequest;
        }
        $headers = $this->routeHeaders($browserMethod, $browserPath, $apiRequest->getMethod(), $apiRequest->getUri()->getPath(), $nonce);
        foreach ($headers as $name => $value) {
            $apiRequest = $apiRequest->withHeader($name, $value);
        }

        return $apiRequest;
    }

    /**
     * Forwarding headers of SPEC 10 step 5 for the API call, from the incoming browser request.
     *
     * Incoming x-forwarded-* are read only when the BFF's own peer is one of $trusted (its front proxies);
     * otherwise the BFF's own view (host header, socket scheme) is used. The peer address is always appended to
     * x-forwarded-for, and an untrusted incoming chain is never copied.
     *
     * @return array{x-forwarded-host: string, x-forwarded-proto: string, x-forwarded-for: string}
     */
    public static function forwardedFrom(ServerRequestInterface $incoming, ?TrustedProxies $trusted = null): array
    {
        $peer = TrustedProxies::peer($incoming);
        $isTrusted = $trusted !== null && $trusted->isTrusted($peer);
        $scheme = strtolower($incoming->getUri()->getScheme());
        if ($scheme === '') {
            $https = $incoming->getServerParams()['HTTPS'] ?? '';
            $scheme = $https !== '' && strtolower((string) $https) !== 'off' ? 'https' : 'http';
        }
        $host = trim($incoming->getHeaderLine('host'));
        $chain = '';
        if ($isTrusted) {
            $forwardedHost = trim(explode(',', $incoming->getHeaderLine('x-forwarded-host'))[0]);
            $forwardedProto = strtolower(trim(explode(',', $incoming->getHeaderLine('x-forwarded-proto'))[0]));
            $host = $forwardedHost !== '' ? $forwardedHost : $host;
            $scheme = $forwardedProto === 'http' || $forwardedProto === 'https' ? $forwardedProto : $scheme;
            $chain = trim($incoming->getHeaderLine('x-forwarded-for'));
        }
        $chain = $peer === null ? $chain : ($chain === '' ? $peer : $chain . ', ' . $peer);

        return ['x-forwarded-host' => strtolower($host), 'x-forwarded-proto' => $scheme, 'x-forwarded-for' => $chain];
    }

    /**
     * Forwarding headers from values the caller already established; prefer forwardedFrom(), which never trusts
     * an incoming chain from an untrusted peer.
     *
     * @return array{x-forwarded-host: string, x-forwarded-proto: string, x-forwarded-for: string}
     */
    public static function forwardedHeaders(string $publicHost, string $scheme, string $clientIp): array
    {
        return [
            'x-forwarded-host' => strtolower($publicHost),
            'x-forwarded-proto' => strtolower($scheme),
            'x-forwarded-for' => $clientIp,
        ];
    }
}
