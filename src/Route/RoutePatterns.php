<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * A route list (SPEC 4.6): path patterns match only request paths, name patterns only route names.
 * Invalid patterns are collected in $invalid (the configuration is then misconfigured) and never match.
 */
final class RoutePatterns
{
    /** @var list<RoutePattern> */
    private readonly array $compiled;

    /** @var list<string> */
    public readonly array $invalid;

    /**
     * @param list<string> $patterns
     */
    public function __construct(public readonly array $patterns)
    {
        $compiled = [];
        $invalid = [];
        foreach ($patterns as $pattern) {
            try {
                $compiled[] = RoutePattern::compile(trim($pattern));
            } catch (InvalidRoutePatternException) {
                $invalid[] = $pattern;
            }
        }
        $this->compiled = $compiled;
        $this->invalid = $invalid;
    }

    public function matches(string $path, ?string $routeName = null): bool
    {
        foreach ($this->compiled as $pattern) {
            if ($pattern->isPath ? $pattern->matchesPath($path) : ($routeName !== null && $routeName !== '' && $pattern->match($routeName, false) !== null)) {
                return true;
            }
        }

        return false;
    }

    public function matchesPath(string $path): bool
    {
        return $this->matches($path, null);
    }

    /**
     * True when every valid pattern is a path pattern.
     */
    public function pathsOnly(): bool
    {
        foreach ($this->compiled as $pattern) {
            if (!$pattern->isPath) {
                return false;
            }
        }

        return true;
    }

    public function isEmpty(): bool
    {
        return $this->compiled === [];
    }
}
