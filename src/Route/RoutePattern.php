<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * One route pattern of SPEC 4.6.
 *
 * A pattern starting with "/" is a path pattern (segments split on "/"), any other a name pattern
 * (segments split on "."). "*" matches one non-empty segment, "**" (at most one per pattern) zero or more segments,
 * "{name}" one captured segment; every other segment matches itself byte for byte. Matching is linear: the segments
 * before "**" must match the head of the subject and those after it the tail, with no backtracking.
 */
final class RoutePattern
{
    public const MAX_PATH_BYTES = 2048;
    public const MAX_NAME_BYTES = 256;
    public const MAX_SEGMENTS = 64;

    /**
     * @param list<string> $head segments before "**" (all segments when there is no "**")
     * @param list<string> $tail segments after "**"
     * @param list<string> $placeholders
     */
    private function __construct(
        public readonly string $source,
        public readonly bool $isPath,
        private readonly array $head,
        private readonly array $tail,
        private readonly bool $glob,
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
        if (preg_match('/[\x00-\x1f\x7f]/', $pattern) === 1) {
            throw new InvalidRoutePatternException('control character in route pattern');
        }
        $isPath = $pattern[0] === '/';
        if (!self::withinLimits($pattern, $isPath)) {
            throw new InvalidRoutePatternException('route pattern over the length or segment limits');
        }
        $segments = self::split($pattern, $isPath);
        $names = [];
        $globAt = null;
        foreach ($segments as $index => $segment) {
            if (preg_match('/^\{([a-z_][a-z0-9_]*)\}$/', $segment, $m) === 1) {
                if (in_array($m[1], $names, true)) {
                    throw new InvalidRoutePatternException('placeholder used twice: ' . $m[1]);
                }
                $names[] = $m[1];
            } elseif ($segment === '**') {
                if ($globAt !== null) {
                    throw new InvalidRoutePatternException('more than one ** in route pattern');
                }
                $globAt = $index;
            } elseif ($segment !== '*' && strpbrk($segment, '*{}') !== false) {
                throw new InvalidRoutePatternException('invalid segment in route pattern: ' . $segment);
            }
        }
        $head = $globAt === null ? $segments : array_slice($segments, 0, $globAt);
        $tail = $globAt === null ? [] : array_slice($segments, $globAt + 1);

        return new self($pattern, $isPath, $head, $tail, $globAt !== null, $names);
    }

    /**
     * Length and segment limits of SPEC 4.6 (2048 bytes for paths, 256 for names, 64 segments).
     */
    public static function withinLimits(string $subject, bool $isPath): bool
    {
        if (strlen($subject) > ($isPath ? self::MAX_PATH_BYTES : self::MAX_NAME_BYTES)) {
            return false;
        }

        return count(self::split($subject, $isPath)) <= self::MAX_SEGMENTS;
    }

    /**
     * A {name} capture never takes ".", "..", encoded "/", "\" or ".", a backslash or a control character.
     */
    public static function captureValid(string $segment): bool
    {
        return $segment !== '' && $segment !== '.' && $segment !== '..'
            && preg_match('/%(2f|5c|2e)|[\x00-\x1f\x7f\\\\]/i', $segment) !== 1;
    }

    /**
     * Captures (placeholder => segment) on a match, null otherwise. A path never matches a name pattern and vice versa;
     * a subject over the limits never matches.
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
        if (!self::withinLimits($subject, $subjectIsPath)) {
            return null;
        }
        $subjects = self::split($subject, $subjectIsPath);
        $count = count($subjects);
        $heads = count($this->head);
        $tails = count($this->tail);
        if ($this->glob ? $count < $heads + $tails : $count !== $heads) {
            return null;
        }
        $captures = self::matchFixed($this->head, array_slice($subjects, 0, $heads));
        if ($captures === null) {
            return null;
        }
        if ($tails === 0) {
            return $captures;
        }
        $tail = self::matchFixed($this->tail, array_slice($subjects, $count - $tails));

        return $tail === null ? null : $captures + $tail;
    }

    public function matchesPath(string $path): bool
    {
        return $this->match($path, true) !== null;
    }

    /**
     * True when the pattern has no wildcard or placeholder segment.
     */
    public function isLiteral(): bool
    {
        if ($this->glob) {
            return false;
        }
        foreach ($this->head as $segment) {
            if ($segment === '*' || str_starts_with($segment, '{')) {
                return false;
            }
        }

        return true;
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
     * One pass over two segment lists of equal length.
     *
     * @param list<string> $patterns
     * @param list<string> $subjects
     *
     * @return array<string, string>|null
     */
    private static function matchFixed(array $patterns, array $subjects): ?array
    {
        $captures = [];
        foreach ($patterns as $i => $pattern) {
            $subject = $subjects[$i];
            if ($pattern === '*') {
                if ($subject === '') {
                    return null;
                }
            } elseif ($pattern !== '' && $pattern[0] === '{' && str_ends_with($pattern, '}')) {
                if (!self::captureValid($subject)) {
                    return null;
                }
                $captures[substr($pattern, 1, -1)] = $subject;
            } elseif ($pattern !== $subject) {
                return null;
            }
        }

        return $captures;
    }
}
