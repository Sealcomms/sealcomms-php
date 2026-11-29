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
use Sealcomms\Route\RoutePatterns;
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

    /** name => [env variable, default, min, max|null] */
    private const NUMERIC = [
        'handshake_ttl' => ['SEALCOMMS_HANDSHAKE_TTL', 120, 30, 300],
        'handshake_per_minute' => ['SEALCOMMS_HANDSHAKE_PER_MINUTE', 5, 1, null],
        'replay_ttl' => ['SEALCOMMS_REPLAY_TTL', 180, 180, null],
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
    public readonly int $segmentMib;
    public readonly int $parallelSegments;
    public readonly int $preloginReportsPerMinute;
    public readonly int $sessionReportsPerMinute;
    public readonly int $skewProbeMinutes;
    public readonly bool $requireRouteSignature;
    public readonly TrustedProxies $trustedProxies;
    /** @var array{details: string, handshake: string, client_incidents: string, incidents: string} */
    public readonly array $endpoints;
    public readonly string $mountPath;
    public readonly RoutePatterns $handshakeRoutes;
    public readonly RoutePatterns $excludedRoutes;
    /** @var list<string> */
    public readonly array $passwordFields;
    public readonly bool $handshakeServerTime;

    /** @var list<string> */
    private array $problems = [];
    /** @var list<string> */
    private array $warnings = [];

    /**
     * @param array<string, mixed> $values snake_case keys (see README); bff_clients is a map id => secret
     */
    private function __construct(array $values, public readonly bool $production)
    {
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
        $mount = $values['mount_path'] ?? '';
        $this->mountPath = is_string($mount) ? rtrim($mount, '/') : '';
        $this->handshakeRoutes = new RoutePatterns(self::stringList($values['handshake_routes'] ?? []));
        $this->excludedRoutes = new RoutePatterns(self::stringList($values['excluded_routes'] ?? []));
        $fields = $values['password_fields'] ?? self::DEFAULT_PASSWORD_FIELDS;
        $this->passwordFields = self::stringList($fields);
        $this->handshakeServerTime = !self::explicitlyFalse($values['handshake_server_time'] ?? true);
    }

    /**
     * @param array<string, mixed> $values
     */
    public static function fromArray(array $values, bool $production): self
    {
        return new self($values, $production);
    }

    /**
     * Builds the configuration from SEALCOMMS_* variables plus the non-environment options
     * (endpoints, mount_path, handshake_routes, excluded_routes, password_fields, handshake_server_time).
     *
     * @param array<string, mixed> $env
     * @param array<string, mixed> $options
     */
    public static function fromEnv(array $env, bool $production, array $options = []): self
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

        return $problems;
    }

    /**
     * @return list<string>
     */
    public function warnings(): array
    {
        return $this->warnings;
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
