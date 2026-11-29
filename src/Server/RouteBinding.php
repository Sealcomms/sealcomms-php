<?php

declare(strict_types=1);

namespace Sealcomms\Server;

use Sealcomms\Crypto\RouteSignature;
use Sealcomms\Error\ErrorCode;
use Sealcomms\Error\SealcommsException;
use Sealcomms\Protocol;
use Sealcomms\Route\PathNormalizer;
use Sealcomms\Route\QueryNormalizer;

/**
 * Route binding and BFF route signature check (SPEC 7.3).
 */
final class RouteBinding
{
    /**
     * @param array<string, string> $bffSecrets client id => secret
     *
     * @return bool whether the request came through a verified BFF
     *
     * @throws SealcommsException route_signature_required | route_signature | route_mismatch
     */
    public static function check(OpenedPayload $opened, RouteRequest $request, array $bffSecrets, bool $requireRouteSignature, int $now): bool
    {
        $method = $request->method;
        $path = PathNormalizer::normalize($request->path);
        $route = $request->header(Protocol::HEADER_ROUTE);
        if ($requireRouteSignature && $route === null) {
            throw SealcommsException::of(ErrorCode::RouteSignatureRequired);
        }
        $viaBff = false;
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
            $parts = explode(' ', $route, 2);
            $method = $parts[0];
            $path = PathNormalizer::normalize($parts[1] ?? '');
            $viaBff = true;
        }
        if (strtoupper($opened->method()) !== strtoupper($method)
            || PathNormalizer::normalize($opened->path()) !== $path
            || !QueryNormalizer::equals($opened->query(), $request->query)) {
            throw SealcommsException::of(ErrorCode::RouteMismatch);
        }

        return $viaBff;
    }
}
