<?php

declare(strict_types=1);

namespace Sealcomms\Bff;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\MessageInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Crypto\RouteSignature;
use Sealcomms\Encoding\Base64;
use Sealcomms\Encoding\Json;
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
     * Base64 nonce of the sealed payload carried by a browser request, or null when the request carries none
     * (excluded or plain routes: no route headers are added then).
     *
     * Order: x-sealcomms-proof, JSON body "request", then x-sealcomms-nonce for multipart.
     */
    public static function extractNonce(MessageInterface $request): ?string
    {
        $proof = $request->getHeaderLine(Protocol::HEADER_PROOF);
        if ($proof !== '') {
            return self::nonceOfPayload($proof);
        }
        $type = strtolower($request->getHeaderLine('content-type'));
        if (str_contains($type, 'multipart/form-data')) {
            $raw = Base64::decodeLength(trim($request->getHeaderLine(Protocol::HEADER_NONCE)), Protocol::NONCE_BYTES);

            return $raw === null ? null : Base64::encode($raw);
        }
        if (str_contains($type, 'json')) {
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
                return self::nonceOfPayload($body['request']);
            }
        }

        return null;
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
     *
     * @template T of RequestInterface
     *
     * @param T $apiRequest
     *
     * @return T
     */
    public function sign(RequestInterface $apiRequest, MessageInterface $browserRequest, string $browserMethod, string $browserPath): RequestInterface
    {
        $apiRequest = $apiRequest
            ->withoutHeader(Protocol::HEADER_CLIENT)
            ->withoutHeader(Protocol::HEADER_ROUTE)
            ->withoutHeader(Protocol::HEADER_ROUTE_SIGNATURE);
        $nonce = self::extractNonce($browserRequest);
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
     * Forwarding headers of SPEC 10 step 5, as established by the front proxy.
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
