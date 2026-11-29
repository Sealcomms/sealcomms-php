<?php

declare(strict_types=1);

namespace Sealcomms\Client;

use Sealcomms\Route\RoutePatterns;

/**
 * Plain sending rule of SPEC 8.5: a route goes out untouched only if it matches both the client's own
 * exclusions and the verified published exclusions of the details answer, both relative to the apiBase path.
 */
final class PlainRouting
{
    /**
     * @param list<string> $published verified excluded_routes of the details answer
     * @param list<string> $local the client's excludedRoutes
     */
    public static function allowed(array $published, array $local, string $path): bool
    {
        return self::allowedUnder('', $published, $local, $path);
    }

    /**
     * The same decision with the path made relative to the URL path of $apiBase (SPEC 4.7); a path outside it is
     * never sent in plain.
     *
     * @param list<string> $published
     * @param list<string> $local
     */
    public static function allowedUnder(string $apiBase, array $published, array $local, string $path): bool
    {
        $relative = RoutePatterns::relativeTo((string) parse_url($apiBase, PHP_URL_PATH), $path);
        if ($relative === null) {
            return false;
        }
        $path = $relative;

        return (new RoutePatterns($published))->matchesPath($path) && (new RoutePatterns($local))->matchesPath($path);
    }
}
