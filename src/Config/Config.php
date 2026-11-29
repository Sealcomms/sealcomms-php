<?php

declare(strict_types=1);

namespace Sealcomms\Config;

use Sealcomms\Keys\InvalidKeyException;
use Sealcomms\Keys\KeyGenerator;
use Sealcomms\Keys\SigningKey;
use Sealcomms\Keys\SigningKeySet;
use Sealcomms\Keys\SigningPublicKey;
use Sealcomms\Keys\TransportKey;
use Sealcomms\Net\TrustedProxies;
use Sealcomms\Protocol;
use Sealcomms\Route\BffRouteAllowlist;
use Sealcomms\Route\RoutePatterns;
use Sealcomms\Server\HandshakeBuckets;
use Sealcomms\Store\NonceStore;

/**
 * Immutable server configuration with the validation of SPEC 4.1, 4.4 and 4.5.
 *
 * Invalid values never fall back silently: they are recorded as problems and make the state misconfigured.
 * Problems and warnings never contain secret values.
 */
final class Config
{
    public const DEFAULT_ENDPOINTS = [
        'details' => '/sealcomms/details',
        'handshake' => '/sealcomms/handshake',
        'client_incidents' => '/sealcomms/client-incidents',
        'incidents' => '/sealcomms/incidents',
    ];

    public const DEFAULT_PASSWORD_FIELDS = ['password', 'password_confirmation', 'current_password', 'new_password'];

    public const DEFAULT_RESPONSE_HEADERS = ['location', 'content-disposition', 'content-language', 'retry-after', 'x-total-count'];

    /** Never sealed into responses: browser-handled or hop-by-hop. */
    public const FORBIDDEN_RESPONSE_HEADERS = [
        'set-cookie', 'set-cookie2', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length', 'content-type', 'content-encoding',
    ];

    /** Environment names that are not production (SPEC 4.4). */
    public const NON_PRODUCTION_ENVIRONMENTS = ['local', 'testing', 'development'];

    /** name => [env variable, default, min, max|null] */
    private const NUMERIC = [
        'handshake_ttl' => ['SEALCOMMS_HANDSHAKE_TTL', 120, 30, 300],
        'handshake_per_minute' => ['SEALCOMMS_HANDSHAKE_PER_MINUTE', 5, 1, null],
        'replay_ttl' => ['SEALCOMMS_REPLAY_TTL', 240, 240, null],
        'handshake_max_outstanding' => ['SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING', 10000, 100, null],
        'segment_mib' => ['SEALCOMMS_SEGMENT_MIB', 4, 1, 16],
        'parallel_segments' => ['SEALCOMMS_PARALLEL_SEGMENTS', 2, 1, 8],
        'prelogin_reports_per_minute' => ['SEALCOMMS_PRELOGIN_REPORTS_PER_MINUTE', 5, 1, null],
        'session_reports_per_minute' => ['SEALCOMMS_SESSION_REPORTS_PER_MINUTE', 6, 1, null],
        'skew_probe_minutes' => ['SEALCOMMS_SKEW_PROBE_MINUTES', 10, 0, 60],
    ];

    private const ENV_SCALARS = [
        'enabled' => 'SEALCOMMS_ENABLED',
        'transport_key' => 'SEALCOMMS_TRANSPORT_KEY',
        'signing_key' => 'SEALCOMMS_SIGNING_KEY',
        'signing_next_key' => 'SEALCOMMS_SIGNING_NEXT_KEY',
        'signing_previous_public_key' => 'SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY',
        'nonce_store' => 'SEALCOMMS_NONCE_STORE',
        'require_shared_store' => 'SEALCOMMS_REQUIRE_SHARED_STORE',
        'trusted_proxies' => 'SEALCOMMS_TRUSTED_PROXIES',
        'require_route_signature' => 'SEALCOMMS_REQUIRE_ROUTE_SIGNATURE',
        'handshake_prefix_shares' => 'SEALCOMMS_HANDSHAKE_PREFIX_SHARES',
    ];

    public readonly bool $enabled;
    public readonly bool $productionDisableAttempt;
    public readonly ?TransportKey $transportKey;
    public readonly SigningKeySet $signingKeys;
    /** @var array<string, string> valid BFF client id => secret */
    public readonly array $bffSecrets;
    /** @var list<string> configured BFF client ids, valid or not */
    public readonly array $bffClientIds;
    public readonly string $nonceStoreName;
    public readonly bool $requireSharedStore;
    public readonly int $handshakeTtl;
    public readonly int $handshakePerMinute;
    public readonly int $replayTtl;
    public readonly int $handshakeMaxOutstanding;
    /** @var array<string, int> prefix ("v4/32", ...) => percent of the handshake cap */
    public readonly array $handshakePrefixShares;
    public readonly int $segmentMib;
    public readonly int $parallelSegments;
    public readonly int $preloginReportsPerMinute;
    public readonly int $sessionReportsPerMinute;
    public readonly int $skewProbeMinutes;
    public readonly bool $requireRouteSignature;
    public readonly TrustedProxies $trustedProxies;
    /** @var array{details: string, handshake: string, client_incidents: string, incidents: string} */
    public readonly array $endpoints;
    /** API mount path (config "api_mount"; "mount_path" is a deprecated alias), without trailing "/". */
    public readonly string $mountPath;
    public readonly RoutePatterns $handshakeRoutes;
    public readonly RoutePatterns $excludedRoutes;
    /** @var list<string> */
    public readonly array $passwordFields;
    public readonly bool $handshakeServerTime;
    public readonly RoutePatterns $publishedExclusions;
    /** @var list<string> lowercase header names sealed into responses */
    public readonly array $responseHeaders;
    public readonly BffRouteAllowlist $bffRoutes;
    /** @var list<string> connection identities of the host's cache, session and queue stores */
    public readonly array $hostStoreIdentities;
    public readonly ?string $environment;
    /** Explicit private directory for incident state; null chooses a per-user default (IncidentStateStores). */
    public readonly ?string $incidentStateDir;
    /** Accept the incident state directory without an owner check (only where ext-posix is missing). */
    public readonly bool $incidentStateTrustOwner;

    /** @var list<string> */
    private array $problems = [];
    /** @var list<string> */
    private array $warnings = [];

    /**
     * @param array<string, mixed> $values snake_case keys (see README); bff_clients is a map id => secret
     */
    public readonly bool $production;

    private function __construct(array $values, ?bool $production)
    {
        $environment = $values['environment'] ?? null;
        $this->environment = is_string($environment) ? $environment : null;
        $production ??= self::isProductionEnvironment($this->environment);
        $this->production = $production;
        $this->enabled = $production || !self::explicitlyFalse($values['enabled'] ?? null);
        $this->productionDisableAttempt = $production && self::explicitlyFalse($values['enabled'] ?? null);

        $this->transportKey = $this->parseTransportKey($values['transport_key'] ?? null);
        $this->signingKeys = $this->parseSigningKeys($values);
        [$this->bffClientIds, $this->bffSecrets] = $this->parseBffClients($values['bff_clients'] ?? []);

        $store = $values['nonce_store'] ?? 'redis';
        $this->nonceStoreName = is_string($store) && trim($store) !== '' ? trim($store) : 'redis';
        $this->requireSharedStore = $production || !self::explicitlyFalse($values['require_shared_store'] ?? null);

        foreach (self::NUMERIC as $name => [$env, $default, $min, $max]) {
            $this->{self::camel($name)} = $this->parseInt($name, $env, $values[$name] ?? null, $default, $min, $max);
        }

        $this->requireRouteSignature = self::explicitlyTrue($values['require_route_signature'] ?? null);
        if ($this->requireRouteSignature && $this->bffClientIds === []) {
            $this->problems[] = 'SEALCOMMS_REQUIRE_ROUTE_SIGNATURE is on but no BFF client is configured';
        }

        $proxies = $values['trusted_proxies'] ?? [];
        $this->trustedProxies = new TrustedProxies(is_array($proxies) || is_string($proxies) ? $proxies : []);
        foreach ($this->trustedProxies->invalid as $entry) {
            $this->warnings[] = 'SEALCOMMS_TRUSTED_PROXIES entry ignored (not an IP or CIDR): ' . $entry;
        }
        if ($this->trustedProxies->isEmpty()) {
            $this->warnings[] = 'SEALCOMMS_TRUSTED_PROXIES is empty: forwarding headers are not trusted from any peer';
        }

        $this->endpoints = $this->parseEndpoints($values['endpoints'] ?? []);
        $mount = $values['api_mount'] ?? $values['mount_path'] ?? '';
        $this->mountPath = is_string($mount) ? rtrim(trim($mount), '/') : '';
        if ($this->mountPath !== '' && (!str_starts_with($this->mountPath, '/') || strpbrk($this->mountPath, '?*{}') !== false)) {
            $this->problems[] = 'api_mount must be an absolute path without query or pattern characters';
        }
        $this->handshakeRoutes = $this->patterns('handshake_routes', $values['handshake_routes'] ?? []);
        $this->excludedRoutes = $this->patterns('excluded_routes', $values['excluded_routes'] ?? []);
        $this->publishedExclusions = $this->patterns('published_exclusions', $values['published_exclusions'] ?? []);
        if (!$this->publishedExclusions->pathsOnly()) {
            $this->problems[] = 'published_exclusions accepts path patterns only';
        }
        $this->responseHeaders = $this->parseResponseHeaders($values['response_headers'] ?? self::DEFAULT_RESPONSE_HEADERS);
        $this->bffRoutes = $this->parseBffRoutes($values['bff_routes'] ?? [], $production);
        $this->hostStoreIdentities = self::stringList($values['host_store_identities'] ?? []);
        $dir = $values['incident_state_dir'] ?? null;
        $this->incidentStateDir = is_string($dir) && trim($dir) !== '' ? trim($dir) : null;
        $this->incidentStateTrustOwner = self::explicitlyTrue($values['incident_state_trust_owner'] ?? null);
        $this->handshakePrefixShares = $this->parseShares($values['handshake_prefix_shares'] ?? null);
        // Both lists are relative to api_mount (SPEC 4.7), so the coverage check always applies.
        if (!$this->excludedRoutes->covers($this->publishedExclusions->patterns)) {
            $this->problems[] = 'published_exclusions must be covered by excluded_routes (a published exclusion the server does not honour)';
        }
        $fields = $values['password_fields'] ?? self::DEFAULT_PASSWORD_FIELDS;
        $this->passwordFields = self::stringList($fields);
        $this->handshakeServerTime = !self::explicitlyFalse($values['handshake_server_time'] ?? true);
    }

    /**
     * @param array<string, mixed> $values
     * @param bool|null $production null derives it from the "environment" key (SPEC 4.4)
     */
    public static function fromArray(array $values, ?bool $production = null): self
    {
        return new self($values, $production);
    }

    /**
     * Every environment name except exactly "local", "testing" or "development" (trimmed, lower-cased) is production;
     * an absent or empty name is production.
     */
    public static function isProductionEnvironment(?string $environment): bool
    {
        return !in_array(strtolower(trim((string) $environment)), self::NON_PRODUCTION_ENVIRONMENTS, true);
    }

    /**
     * Builds the configuration from SEALCOMMS_* variables plus the non-environment options
     * (endpoints, api_mount, handshake_routes, excluded_routes, password_fields, handshake_server_time,
     * published_exclusions, response_headers, bff_routes, host_store_identities, environment).
     *
     * @param array<string, mixed> $env
     * @param bool|null $production null derives it from the "environment" option (SPEC 4.4)
     * @param array<string, mixed> $options
     */
    public static function fromEnv(array $env, ?bool $production = null, array $options = []): self
    {
        $values = [];
        foreach (self::ENV_SCALARS as $name => $variable) {
            if (array_key_exists($variable, $env)) {
                $values[$name] = $env[$variable];
            }
        }
        foreach (self::NUMERIC as $name => [$variable]) {
            if (array_key_exists($variable, $env)) {
                $values[$name] = $env[$variable];
            }
        }
        $clients = [];
        $list = trim((string) ($env['SEALCOMMS_BFF_CLIENTS'] ?? ''));
        if ($list !== '') {
            foreach (explode(',', $list) as $id) {
                $id = trim($id);
                $secret = $env[KeyGenerator::bffSecretVariable($id)] ?? null;
                $clients[] = [$id, is_string($secret) ? $secret : null];
            }
        }
        $values['bff_clients'] = $clients;

        return new self(array_merge($values, $options), $production);
    }

    /**
     * explicitly_false of SPEC 4.4.
     */
    public static function explicitlyFalse(mixed $value): bool
    {
        return $value === false
            || (is_string($value) && in_array(strtolower(trim($value)), ['false', '0', 'off', 'no'], true));
    }

    /**
     * Boolean parse where absent, empty or unparseable means false.
     */
    public static function explicitlyTrue(mixed $value): bool
    {
        return $value === true || $value === 1
            || (is_string($value) && in_array(strtolower(trim($value)), ['true', '1', 'on', 'yes'], true));
    }

    /**
     * Configuration problems (4.5), including the nonce store rule when a store is given.
     *
     * @return list<string>
     */
    public function problems(?NonceStore $store = null): array
    {
        $problems = $this->problems;
        if ($store === null) {
            $problems[] = 'no nonce store is available (' . $this->nonceStoreName . ')';
        } elseif ($this->requireSharedStore && !$store->isShared()) {
            $problems[] = 'the nonce store is not shared but shared storage is required' . ($this->production ? ' (always in production)' : '');
        }
        if ($store !== null && $this->production) {
            if (in_array($store->identity(), $this->hostStoreIdentities, true)) {
                $problems[] = 'the nonce store must be dedicated: it shares its connection with the application cache, session or queue store';
            }
            $policy = $this->evictionPolicy($store);
            if ($policy !== false && $policy !== null && $policy !== 'noeviction') {
                $problems[] = 'the nonce store eviction policy must be noeviction, got ' . self::printable($policy);
            }
        }

        return $problems;
    }

    /**
     * Configuration warnings, plus the nonce store ones when a store is given.
     *
     * @return list<string>
     */
    public function warnings(?NonceStore $store = null): array
    {
        $warnings = $this->warnings;
        if ($store !== null) {
            $policy = $this->evictionPolicy($store);
            if ($policy === null) {
                $warnings[] = 'the nonce store eviction policy could not be read (CONFIG GET refused); make sure it is noeviction';
            } elseif ($policy !== false && $policy !== 'noeviction' && !$this->production) {
                $warnings[] = 'the nonce store eviction policy is ' . self::printable($policy) . '; production requires noeviction';
            }
        }

        return $warnings;
    }

    /**
     * @return string|false|null the policy, null when refused, false when the store is unreachable
     */
    private function evictionPolicy(NonceStore $store): string|false|null
    {
        try {
            return $store->evictionPolicy();
        } catch (\Sealcomms\Store\NonceStoreException) {
            return false;
        }
    }

    public function isConfigured(?NonceStore $store): bool
    {
        return $this->problems($store) === [];
    }

    public function state(?NonceStore $store): TransportState
    {
        if (!$this->enabled) {
            return TransportState::Plain;
        }

        return $this->isConfigured($store) ? TransportState::Secure : TransportState::Misconfigured;
    }

    /**
     * Request path relative to api_mount (SPEC 4.7), or null when it lies outside the mount.
     */
    public function relativePath(string $path): ?string
    {
        return RoutePatterns::relativeTo($this->mountPath, $path);
    }

    public function segmentSize(): int
    {
        return $this->segmentMib * Protocol::MIB;
    }

    public function signingKey(): ?SigningKey
    {
        return $this->signingKeys->current;
    }

    private function parseTransportKey(mixed $value): ?TransportKey
    {
        if (!is_string($value) || trim($value) === '') {
            $this->problems[] = 'SEALCOMMS_TRANSPORT_KEY is missing';

            return null;
        }
        try {
            return TransportKey::fromBase64($value);
        } catch (InvalidKeyException) {
            $this->problems[] = 'SEALCOMMS_TRANSPORT_KEY must be standard base64 of 32 bytes';

            return null;
        }
    }

    /**
     * @param array<string, mixed> $values
     */
    private function parseSigningKeys(array $values): SigningKeySet
    {
        $current = $this->parseSigningKey($values['signing_key'] ?? null, 'SEALCOMMS_SIGNING_KEY');
        if ($current === null && self::blank($values['signing_key'] ?? null) && $this->production) {
            $this->problems[] = 'SEALCOMMS_SIGNING_KEY is required in production';
        }
        $next = $this->parseSigningKey($values['signing_next_key'] ?? null, 'SEALCOMMS_SIGNING_NEXT_KEY');
        $previous = null;
        $raw = $values['signing_previous_public_key'] ?? null;
        if (!self::blank($raw)) {
            try {
                $previous = SigningPublicKey::fromBase64((string) $raw);
            } catch (InvalidKeyException) {
                $this->problems[] = 'SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY must be standard base64 of 32 bytes';
            }
        }
        $set = new SigningKeySet($current, $next, $previous);
        if (!$set->pairwiseDistinct()) {
            $this->problems[] = 'current, next and previous signing keys must be pairwise different';
        }

        return $set;
    }

    private function parseSigningKey(mixed $value, string $variable): ?SigningKey
    {
        if (self::blank($value)) {
            return null;
        }
        try {
            return SigningKey::fromBase64((string) $value);
        } catch (InvalidKeyException) {
            $this->problems[] = $variable . ' must be standard base64 of a consistent 64-byte Ed25519 secret key';

            return null;
        }
    }

    /**
     * @return array{0: list<string>, 1: array<string, string>}
     */
    private function parseBffClients(mixed $clients): array
    {
        $pairs = [];
        if (is_array($clients)) {
            foreach ($clients as $key => $value) {
                if (is_array($value) && array_is_list($value)) {
                    $pairs[] = [(string) ($value[0] ?? ''), isset($value[1]) && is_string($value[1]) ? $value[1] : null];
                } else {
                    $pairs[] = [(string) $key, is_string($value) ? $value : null];
                }
            }
        } else {
            $this->problems[] = 'bff_clients must be a map of client id => secret';
        }
        $ids = [];
        $secrets = [];
        foreach ($pairs as [$id, $secret]) {
            $ids[] = $id;
            if (preg_match(Protocol::BFF_CLIENT_ID_PATTERN, $id) !== 1) {
                $this->problems[] = 'BFF client id "' . self::printable($id) . '" does not match ' . trim(Protocol::BFF_CLIENT_ID_PATTERN, '/');
                continue;
            }
            if (isset($secrets[$id])) {
                $this->problems[] = 'BFF client id "' . $id . '" is listed twice';
                continue;
            }
            if ($secret === null || $secret === '') {
                $this->problems[] = KeyGenerator::bffSecretVariable($id) . ' is missing';
                continue;
            }
            if (strlen($secret) < Protocol::BFF_SECRET_MIN_BYTES) {
                $this->problems[] = KeyGenerator::bffSecretVariable($id) . ' must be at least 32 bytes';
                continue;
            }
            $secrets[$id] = $secret;
        }
        if (count(array_unique(array_values($secrets))) !== count($secrets)) {
            $this->problems[] = 'BFF secrets must be pairwise different';
        }

        return [$ids, $secrets];
    }

    private function parseInt(string $name, string $variable, mixed $value, int $default, int $min, ?int $max): int
    {
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return $default;
        }
        if (is_string($value) && preg_match('/^\s*-?\d+\s*$/', $value) === 1) {
            $value = (int) trim($value);
        }
        if (!is_int($value)) {
            $this->problems[] = $variable . ' must be an integer';

            return $default;
        }
        if ($value < $min || ($max !== null && $value > $max)) {
            $this->problems[] = $variable . ' must be in ' . $min . '..' . ($max ?? 'inf') . ', got ' . $value;

            return $default;
        }

        return $value;
    }

    /**
     * @return array{details: string, handshake: string, client_incidents: string, incidents: string}
     */
    private function parseEndpoints(mixed $endpoints): array
    {
        $out = self::DEFAULT_ENDPOINTS;
        if (!is_array($endpoints)) {
            $this->problems[] = 'endpoints must be a map';

            return $out;
        }
        foreach ($endpoints as $name => $path) {
            if (!array_key_exists($name, $out)) {
                $this->problems[] = 'unknown endpoint "' . self::printable((string) $name) . '"';
                continue;
            }
            if (!is_string($path) || !str_starts_with($path, '/') || str_contains($path, '?') || str_contains($path, '*')) {
                $this->problems[] = 'endpoint "' . $name . '" must be an absolute path without query or wildcard';
                continue;
            }
            $out[$name] = rtrim($path, '/') === '' ? '/' : rtrim($path, '/');
        }
        if (count(array_unique($out)) !== count($out)) {
            $this->problems[] = 'endpoint paths must be distinct';
        }

        return $out;
    }

    /**
     * SEALCOMMS_HANDSHAKE_PREFIX_SHARES: "v4/32=2,v4/24=10,v6/64=2,v6/56=10,v6/48=10"; omitted prefixes keep the default.
     *
     * @return array<string, int>
     */
    private function parseShares(mixed $value): array
    {
        $shares = HandshakeBuckets::DEFAULT_SHARES;
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return $shares;
        }
        $pairs = [];
        if (is_string($value)) {
            foreach (explode(',', $value) as $entry) {
                $parts = explode('=', $entry, 2);
                $pairs[trim($parts[0])] = isset($parts[1]) ? trim($parts[1]) : null;
            }
        } elseif (is_array($value)) {
            $pairs = $value;
        }
        foreach ($pairs as $prefix => $share) {
            $prefix = (string) $prefix;
            if (is_string($share) && preg_match('/^\d+$/', $share) === 1) {
                $share = (int) $share;
            }
            if (!array_key_exists($prefix, $shares) || !is_int($share) || $share < 1 || $share > 100) {
                $this->problems[] = 'SEALCOMMS_HANDSHAKE_PREFIX_SHARES: "' . self::printable($prefix) . '" must be one of '
                    . implode(', ', array_keys(HandshakeBuckets::DEFAULT_SHARES)) . ' with an integer share 1..100';
                continue;
            }
            $shares[$prefix] = $share;
        }

        return $shares;
    }

    private function patterns(string $key, mixed $value): RoutePatterns
    {
        $patterns = new RoutePatterns(self::stringList($value));
        foreach ($patterns->invalid as $pattern) {
            $this->problems[] = $key . ': invalid route pattern "' . self::printable($pattern) . '"';
        }

        return $patterns;
    }

    /**
     * @return list<string>
     */
    private function parseResponseHeaders(mixed $value): array
    {
        $out = [];
        foreach (self::stringList($value) as $name) {
            if (preg_match("/^[a-z0-9!#$%&'*+.^_`|~-]+$/", $name) !== 1) {
                $this->problems[] = 'response_headers: "' . self::printable($name) . '" is not a lowercase header name';
            } elseif (in_array($name, self::FORBIDDEN_RESPONSE_HEADERS, true)) {
                $this->problems[] = 'response_headers: "' . $name . '" can never be sealed';
            } else {
                $out[] = $name;
            }
        }

        return array_values(array_unique($out));
    }

    private function parseBffRoutes(mixed $routes, bool $production): BffRouteAllowlist
    {
        if (!is_array($routes)) {
            $this->problems[] = 'bff_routes must be a map of client id => mappings';
            $routes = [];
        }
        $allowlist = new BffRouteAllowlist($routes, !$production);
        foreach ($allowlist->problems as $problem) {
            $this->problems[] = $problem;
        }
        foreach ($this->bffClientIds as $id) {
            if ($allowlist->hasEntry($id)) {
                continue;
            }
            if ($production) {
                $this->problems[] = 'bff_routes has no entry for BFF client "' . self::printable($id) . '" (required in production)';
            } else {
                $this->warnings[] = 'bff_routes has no entry for BFF client "' . self::printable($id) . '": every route is allowed outside production';
            }
        }
        foreach (array_keys($routes) as $id) {
            if (!in_array((string) $id, $this->bffClientIds, true)) {
                $this->problems[] = 'bff_routes names an unknown BFF client "' . self::printable((string) $id) . '"';
            }
        }

        return $allowlist;
    }

    private static function blank(mixed $value): bool
    {
        return $value === null || (is_string($value) && trim($value) === '');
    }

    /**
     * @return list<string>
     */
    private static function stringList(mixed $value): array
    {
        if (is_string($value)) {
            $value = explode(',', $value);
        }
        if (!is_array($value)) {
            return [];
        }

        return array_values(array_filter(array_map(static fn ($v): string => trim((string) $v), $value), static fn (string $v): bool => $v !== ''));
    }

    private static function camel(string $name): string
    {
        return lcfirst(str_replace('_', '', ucwords($name, '_')));
    }

    private static function printable(string $value): string
    {
        return substr((string) preg_replace('/[^\x20-\x7e]/', '?', $value), 0, 40);
    }

    public function __debugInfo(): array
    {
        return [
            'enabled' => $this->enabled,
            'production' => $this->production,
            'transportKeyId' => $this->transportKey?->keyId,
            'signingKeyId' => $this->signingKeys->current?->keyId(),
            'bffClients' => $this->bffClientIds,
            'problems' => $this->problems,
        ];
    }
}
