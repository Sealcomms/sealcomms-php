<?php

declare(strict_types=1);

namespace Sealcomms\Route;

/**
 * Per-client allowlist of browser-route -> API-route mappings (SPEC 7.3.1).
 */
final class BffRouteAllowlist
{
    /** @var array<string, list<array{bm: string, bp: RoutePattern, am: string, ap: RoutePattern}>> */
    private array $entries = [];

    /** @var list<string> */
    public readonly array $problems;

    /**
     * @param array<string, mixed> $routes client id => list of {"browser": "<M> <path pattern>", "api": "<M> <path pattern>"}
     * @param bool $allowMissing a client without any entry may use every route (outside production only)
     */
    public function __construct(array $routes, private readonly bool $allowMissing = false)
    {
        $problems = [];
        foreach ($routes as $client => $list) {
            $client = (string) $client;
            $this->entries[$client] = [];
            if (!is_array($list) || !array_is_list($list)) {
                $problems[] = 'bff_routes for "' . $client . '" must be a list of mappings';
                continue;
            }
            foreach ($list as $i => $mapping) {
                try {
                    if (!is_array($mapping) || !is_string($mapping['browser'] ?? null) || !is_string($mapping['api'] ?? null)) {
                        throw new InvalidRoutePatternException('mapping needs "browser" and "api" strings');
                    }
                    [$bm, $bp] = self::side($mapping['browser']);
                    [$am, $ap] = self::side($mapping['api']);
                    foreach ($ap->placeholders as $name) {
                        if (!in_array($name, $bp->placeholders, true)) {
                            throw new InvalidRoutePatternException('API placeholder {' . $name . '} is not in the browser pattern');
                        }
                    }
                    $this->entries[$client][] = ['bm' => $bm, 'bp' => $bp, 'am' => $am, 'ap' => $ap];
                } catch (InvalidRoutePatternException $e) {
                    $problems[] = 'bff_routes["' . $client . '"][' . $i . ']: ' . $e->getMessage();
                }
            }
        }
        $this->problems = $problems;
    }

    public function hasEntry(string $client): bool
    {
        return array_key_exists($client, $this->entries);
    }

    /**
     * @param string $browserRoute "<METHOD> <browser path>" from x-sealcomms-route
     */
    public function allows(string $client, string $browserRoute, string $apiMethod, string $apiPath): bool
    {
        if (!$this->hasEntry($client)) {
            return $this->allowMissing;
        }
        $parts = explode(' ', $browserRoute, 2);
        $browserMethod = strtoupper($parts[0]);
        $browserPath = PathNormalizer::normalize($parts[1] ?? '');
        $apiMethod = strtoupper($apiMethod);
        foreach ($this->entries[$client] as $e) {
            if (($e['bm'] !== '*' && $e['bm'] !== $browserMethod) || ($e['am'] !== '*' && $e['am'] !== $apiMethod)) {
                continue;
            }
            $browser = $e['bp']->match($browserPath, true);
            $api = $e['ap']->match($apiPath, true);
            if ($browser === null || $api === null) {
                continue;
            }
            $same = true;
            foreach ($api as $name => $value) {
                if (($browser[$name] ?? null) !== $value) {
                    $same = false;
                    break;
                }
            }
            if ($same) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{0: string, 1: RoutePattern}
     */
    private static function side(string $value): array
    {
        $parts = explode(' ', trim($value), 2);
        if (count($parts) !== 2 || preg_match('/^(\*|[A-Z]+)$/', $parts[0]) !== 1) {
            throw new InvalidRoutePatternException('expected "<METHOD> <path pattern>": ' . $value);
        }
        $pattern = RoutePattern::compile($parts[1]);
        if (!$pattern->isPath) {
            throw new InvalidRoutePatternException('bff_routes needs path patterns: ' . $parts[1]);
        }

        return [$parts[0], $pattern];
    }
}
