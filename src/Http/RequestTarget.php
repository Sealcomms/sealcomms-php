<?php

declare(strict_types=1);

namespace Sealcomms\Http;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Raw path and query as received on the request line, before any framework normalization (SPEC 7.3).
 */
final class RequestTarget
{
    /**
     * @return array{0: string, 1: string} [path, query]
     */
    public static function of(ServerRequestInterface $request, bool $useRequestUri = true): array
    {
        $uri = $useRequestUri ? ($request->getServerParams()['REQUEST_URI'] ?? null) : null;
        if (is_string($uri) && $uri !== '') {
            if (!str_starts_with($uri, '/')) {
                $parts = parse_url($uri);
                if (is_array($parts)) {
                    return [$parts['path'] ?? '/', $parts['query'] ?? ''];
                }
            } else {
                $split = explode('?', $uri, 2);

                return [$split[0], $split[1] ?? ''];
            }
        }
        $path = $request->getUri()->getPath();

        return [$path === '' ? '/' : $path, $request->getUri()->getQuery()];
    }
}
