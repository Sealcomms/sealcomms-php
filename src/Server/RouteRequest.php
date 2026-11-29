<?php

declare(strict_types=1);

namespace Sealcomms\Server;

/**
 * The request as received by the API, for the route check of SPEC 7.3.
 */
final class RouteRequest
{
    /**
     * @param array<string, string> $headers lower-case route headers (x-sealcomms-client, -route, -route-signature)
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly string $query,
        public readonly array $headers = [],
    ) {
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }
}
