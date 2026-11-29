<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * Route patterns with "*" as the only wildcard (SPEC 4.1, NOTES 2.5).
 *
 * A pattern starting with "/" is a path glob matched against the normalized request path.
 * Any other pattern matches the route name, or the path without its leading "/".
 */
final class RoutePatterns
{
    /** @var list<array{regex: string, path: bool}> */
    private readonly array $compiled;

    /**
     * @param list<string> $patterns
     */
    public function __construct(public readonly array $patterns)
    {
        $compiled = [];
        foreach ($patterns as $pattern) {
            $pattern = trim($pattern);
            if ($pattern === '') {
                continue;
            }
            $isPath = str_starts_with($pattern, '/');
            if ($isPath) {
                $pattern = PathNormalizer::normalize($pattern);
            }
            $compiled[] = ['regex' => '#^' . str_replace('\*', '.*', preg_quote($pattern, '#')) . '$#s', 'path' => $isPath];
        }
        $this->compiled = $compiled;
    }

    public function matches(string $path, ?string $routeName = null): bool
    {
        $path = PathNormalizer::normalize($path);
        $relative = ltrim($path, '/');
        foreach ($this->compiled as $c) {
            if ($c['path']) {
                if (preg_match($c['regex'], $path) === 1) {
                    return true;
                }
                continue;
            }
            if (preg_match($c['regex'], $relative) === 1 || ($routeName !== null && $routeName !== '' && preg_match($c['regex'], $routeName) === 1)) {
                return true;
            }
        }

        return false;
    }

    public function isEmpty(): bool
    {
        return $this->compiled === [];
    }
}
