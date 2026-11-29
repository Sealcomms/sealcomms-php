<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Route\RoutePatterns;

/**
 * Plain sending rule of SPEC 8.5: a route goes out untouched only if it matches both the client's own
 * exclusions and the verified published exclusions of the details answer.
 */
final class PlainRouting
{
    /**
     * @param list<string> $published verified excluded_routes of the details answer
     * @param list<string> $local the client's excludedRoutes
     */
    public static function allowed(array $published, array $local, string $path): bool
    {
        return (new RoutePatterns($published))->matchesPath($path) && (new RoutePatterns($local))->matchesPath($path);
    }
}
