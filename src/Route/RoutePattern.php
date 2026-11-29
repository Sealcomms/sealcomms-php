<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * One route pattern of SPEC 4.6.
 *
 * A pattern starting with "/" is a path pattern (segments split on "/"), any other a name pattern
 * (segments split on "."). "*" matches one non-empty segment, "**" zero or more segments,
 * "{name}" one non-empty segment captured; every other segment matches itself byte for byte.
 */
final class RoutePattern
{
    /**
     * @param list<string> $segments
     * @param list<string> $placeholders
     */
    private function __construct(
        public readonly string $source,
        public readonly bool $isPath,
        private readonly array $segments,
        public readonly array $placeholders,
    ) {
    }

    /**
     * @throws InvalidRoutePatternException
     */
    public static function compile(string $pattern): self
    {
        if ($pattern === '') {
            throw new InvalidRoutePatternException('empty route pattern');
        }
        $isPath = $pattern[0] === '/';
        $segments = self::split($pattern, $isPath);
        $names = [];
        foreach ($segments as $segment) {
            if (preg_match('/^\{([a-z_][a-z0-9_]*)\}$/', $segment, $m) === 1) {
                if (in_array($m[1], $names, true)) {
                    throw new InvalidRoutePatternException('placeholder used twice: ' . $m[1]);
                }
                $names[] = $m[1];
            } elseif ($segment !== '*' && $segment !== '**' && strpbrk($segment, '*{}') !== false) {
                throw new InvalidRoutePatternException('invalid segment in route pattern: ' . $segment);
            }
        }

        return new self($pattern, $isPath, $segments, $names);
    }

    /**
     * Captures (placeholder => segment) on a match, null otherwise. A path never matches a name pattern and vice versa.
     *
     * @return array<string, string>|null
     */
    public function match(string $subject, bool $subjectIsPath): ?array
    {
        if ($subjectIsPath !== $this->isPath) {
            return null;
        }
        if ($subjectIsPath) {
            $subject = PathNormalizer::normalize($subject);
        }

        return self::matchSegments($this->segments, self::split($subject, $subjectIsPath));
    }

    public function matchesPath(string $path): bool
    {
        return $this->match($path, true) !== null;
    }

    /**
     * @return list<string>
     */
    private static function split(string $value, bool $isPath): array
    {
        if ($isPath) {
            return $value === '/' ? [] : explode('/', substr($value, 1));
        }

        return explode('.', $value);
    }

    /**
     * @param list<string> $patterns
     * @param list<string> $subjects
     *
     * @return array<string, string>|null
     */
    private static function matchSegments(array $patterns, array $subjects): ?array
    {
        if ($patterns === []) {
            return $subjects === [] ? [] : null;
        }
        $pattern = $patterns[0];
        $rest = array_slice($patterns, 1);
        if ($pattern === '**') {
            for ($k = 0, $n = count($subjects); $k <= $n; $k++) {
                $result = self::matchSegments($rest, array_slice($subjects, $k));
                if ($result !== null) {
                    return $result;
                }
            }

            return null;
        }
        if ($subjects === []) {
            return null;
        }
        $subject = $subjects[0];
        $captures = [];
        if ($pattern === '*') {
            if ($subject === '') {
                return null;
            }
        } elseif (str_starts_with($pattern, '{') && str_ends_with($pattern, '}')) {
            if ($subject === '') {
                return null;
            }
            $captures[substr($pattern, 1, -1)] = $subject;
        } elseif ($pattern !== $subject) {
            return null;
        }
        $tail = self::matchSegments($rest, array_slice($subjects, 1));

        return $tail === null ? null : $captures + $tail;
    }
}
