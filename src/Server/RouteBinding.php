<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Crypto\RouteSignature;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use Sealcomms\Route\BffRouteAllowlist;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\RoutePattern;
use Sealcomms\Route\QueryNormalizer;

/**
 * Route binding and BFF route signature check (SPEC 7.3).
 */
final class RouteBinding
{
    /**
     * @param array<string, string> $bffSecrets client id => secret
     * @param BffRouteAllowlist|null $allowlist null allows every route pair
     * @param bool $sessionRequest true for a session request: the BFF client must equal $sessionBffClient
     * @param string|null $sessionBffClient the client bound to the session at login (null = direct)
     *
     * @return string|null the verified BFF client id, or null for a direct request
     *
     * @throws SealcommsException route_too_long | route_signature_required | route_signature | route_not_allowed | client_mismatch | invalid_query | route_mismatch
     */
    public static function check(
        OpenedPayload $opened,
        RouteRequest $request,
        array $bffSecrets,
        bool $requireRouteSignature,
        int $now,
        ?BffRouteAllowlist $allowlist = null,
        bool $sessionRequest = false,
        ?string $sessionBffClient = null,
    ): ?string {
        $method = $request->method;
        $path = PathNormalizer::normalize($request->path);
        $route = $request->header(Protocol::HEADER_ROUTE);
        if (!RoutePattern::withinLimits($path, true)
            || ($route !== null && !RoutePattern::withinLimits(PathNormalizer::normalize(explode(' ', $route, 2)[1] ?? ''), true))) {
            throw SealcommsException::of(ErrorCode::RouteTooLong);
        }
        if ($requireRouteSignature && $route === null) {
            throw SealcommsException::of(ErrorCode::RouteSignatureRequired);
        }
        $client = null;
        if ($route !== null) {
            $ok = RouteSignature::verify(
                $bffSecrets,
                $request->header(Protocol::HEADER_CLIENT),
                $route,
                $method,
                $path,
                $opened->nonceBase64(),
                $request->header(Protocol::HEADER_ROUTE_SIGNATURE),
                $now,
            );
            if (!$ok) {
                throw SealcommsException::of(ErrorCode::RouteSignature);
            }
            $client = (string) $request->header(Protocol::HEADER_CLIENT);
            if ($allowlist !== null && !$allowlist->allows($client, $route, $method, $path)) {
                throw SealcommsException::of(ErrorCode::RouteNotAllowed);
            }
            $parts = explode(' ', $route, 2);
            $method = $parts[0];
            $path = PathNormalizer::normalize($parts[1] ?? '');
        }
        if ($sessionRequest && $client !== $sessionBffClient) {
            throw SealcommsException::of(ErrorCode::ClientMismatch);
        }
        if (!QueryNormalizer::namesValid($request->query)) {
            throw SealcommsException::of(ErrorCode::InvalidQuery);
        }
        if (strtoupper($opened->method()) !== strtoupper($method)
            || PathNormalizer::normalize($opened->path()) !== $path
            || !QueryNormalizer::equals($opened->query(), $request->query)) {
            throw SealcommsException::of(ErrorCode::RouteMismatch);
        }

        return $client;
    }
}
