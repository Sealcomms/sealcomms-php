# sealcomms-php

Framework-agnostic PHP core of **Sealcomms** (`sealcomms-v1`): end-to-end sealed transport between a browser, an optional BFF and a PHP API, built on libsodium (X25519, XSalsa20-Poly1305, Ed25519, BLAKE2b).

The protocol is defined in [`sealcomms-spec`](../sealcomms-spec) (`SPEC.md`, draft 1.4.2). This package implements the server side (configuration, handshake, details statement, request opening, replay protection, response sealing, files, incidents), a PSR-15 middleware, a BFF route signer and the client-side checks for PHP clients. It has no framework, storage or notification code: everything host-specific goes through small interfaces.

- PHP >= 8.2 with `ext-sodium`
- Runtime dependencies: PSR interfaces only (`psr/http-message`, `psr/http-server-middleware`, `psr/http-factory`, `psr/event-dispatcher`, `psr/clock`, `psr/log`)
- Optional: `predis/predis` or `ext-redis` for the shared Redis nonce store

## Install

```bash
composer require santosalan/sealcomms-php
```

## Configuration

`Config::fromEnv($env, $isProduction, $options)` reads the reference variables; `Config::fromArray($values, $isProduction)` takes the same settings as snake_case keys (`transport_key`, `signing_key`, `bff_clients` as a map `id => secret`, `handshake_ttl`, ...). Invalid values never fall back silently: they are listed by `$config->problems($store)` and make the state `misconfigured`.

| Variable | Default | Validation |
| --- | --- | --- |
| `SEALCOMMS_ENABLED` | absent = ON | Only an explicit `false`/`0`/`off`/`no` disables, and only outside production. In production a false value is ignored and raises `production_disable_attempt` once per process. |
| `SEALCOMMS_TRANSPORT_KEY` | required | Standard base64 of a 32-byte X25519 secret key. |
| `SEALCOMMS_SIGNING_KEY` | required in production | Standard base64 of a 64-byte Ed25519 secret (`seed \|\| public`), checked for consistency. |
| `SEALCOMMS_SIGNING_NEXT_KEY` | empty | Same format; published, never signs. |
| `SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY` | empty | Base64 of a 32-byte Ed25519 public key; published during a rotation. Current, next and previous must differ. |
| `SEALCOMMS_BFF_CLIENTS` | empty | Comma-separated ids matching `^[a-z0-9][a-z0-9_-]{0,31}$`. |
| `SEALCOMMS_BFF_SECRET_<ID>` | — | One per id (`<ID>` upper-cased, `-` -> `_`), at least 32 bytes, pairwise distinct. |
| `SEALCOMMS_NONCE_STORE` | `redis` | Name of the store; the host resolves it to a `NonceStore`. It must be dedicated (its own Redis instance or database index); in production a store whose `identity()` equals one of `host_store_identities`, or whose eviction policy is not `noeviction`, is `misconfigured`. |
| `SEALCOMMS_REQUIRE_SHARED_STORE` | `true` | Only an explicit false outside production allows a non-shared store. |
| `SEALCOMMS_HANDSHAKE_TTL` | `120` | Integer 30..300. |
| `SEALCOMMS_HANDSHAKE_PER_MINUTE` | `5` | Integer >= 1, per client rate key (IPv4 address, or IPv6 /64). |
| `SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING` | `10000` | Integer >= 100; global cap on handshakes issued and not consumed. |
| `SEALCOMMS_HANDSHAKE_PREFIX_SHARES` | `v4/32=2,v4/24=10,v6/64=2,v6/56=10,v6/48=10` | Percent of the cap one address prefix may hold, integers 1..100; omitted prefixes keep their default. |
| `SEALCOMMS_REPLAY_TTL` | `240` | Integer >= 240. |
| `SEALCOMMS_SEGMENT_MIB` | `4` | Integer 1..16. |
| `SEALCOMMS_PARALLEL_SEGMENTS` | `2` | Integer 1..8. |
| `SEALCOMMS_PRELOGIN_REPORTS_PER_MINUTE` | `5` | Integer >= 1, per client IP. |
| `SEALCOMMS_SESSION_REPORTS_PER_MINUTE` | `6` | Integer >= 1, per session. |
| `SEALCOMMS_TRUSTED_PROXIES` | empty | Comma-separated IPs/CIDRs allowed to set `x-forwarded-*`. Empty trusts nobody (warning). |
| `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` | `false` | `true`/`1`/`on`/`yes` refuses direct API access with `403 route_signature_required`. Needs at least one BFF client. |
| `SEALCOMMS_SKEW_PROBE_MINUTES` | `10` | Integer 0..60; 0 and 1 disable the clock-skew probe. |

Non-environment options (third argument of `fromEnv`, or keys of `fromArray`):

| Key | Default | Meaning |
| --- | --- | --- |
| `endpoints` | `details`, `handshake`, `client_incidents`, `incidents` under `/sealcomms/` | Endpoint paths, relative to `mount_path`. |
| `api_mount` | `''` | API mount path (e.g. `/api`). Endpoint paths, `excluded_routes`, `handshake_routes` and `published_exclusions` are relative to it (SPEC 4.7): `/public/hook` means `/api/public/hook`; a path outside the mount matches none of them. `bff_routes` is not affected (browser side: the browser route; API side: the full signed API path). `mount_path` is a deprecated alias. |
| `handshake_routes` | `[]` | Routes that consume a handshake (login, password reset, ...). |
| `excluded_routes` | `[]` | Routes outside the mechanism; must equal the client's list. |
| `password_fields` | `password`, `password_confirmation`, `current_password`, `new_password` | Never altered by input normalization, at any depth. |
| `environment` | — | Deployment environment name. Everything except `local`, `testing` and `development` is production; `fromArray($values)` / `fromEnv($env)` derive production from it when the second argument is null. |
| `published_exclusions` | `[]` | Browser-facing path patterns clients may send in plain; signed in the details statement. |
| `response_headers` | `location`, `content-disposition`, `content-language`, `retry-after`, `x-total-count` | Host headers moved into the sealed envelope (`set-cookie` and hop-by-hop headers are refused). |
| `bff_routes` | `{}` | Per BFF client, a list of `{"browser": "<M> <path pattern>", "api": "<M> <path pattern>"}`; `{name}` placeholders must capture the same segment on both sides. Required for every client in production; outside production a client without an entry may use every route (warning). |
| `incident_state_dir` | — | Private directory (mode 0700, owned by the process user) for incident state; startup fails when it is not private. Without it, the first private per-user location that works is used (`$XDG_RUNTIME_DIR/sealcomms`, `$HOME/.cache/sealcomms`, `<temp>/sealcomms-<uid>-<tag>` with `<tag>` an HMAC under the transport secret key, so other local users cannot predict it); a location that is not private is skipped, and if none works the state stays in memory and the server raises the incident `incident_state_unavailable` (medium). Set it explicitly in production. |
| `incident_state_trust_owner` | `false` | Skip the owner check where ext-posix is missing; without it, such a directory is refused. |
| `host_store_identities` | `[]` | Connection identities of the host's cache, session and queue stores, for the dedication check. |
| `handshake_server_time` | `true` | Add `server_time` to a 2xx JSON-object response of a handshake route that lacks it. The middleware option of the same name overrides it. |

Route patterns (SPEC 4.6): a pattern starting with `/` matches only request paths, any other only route names (through the middleware's `route_name_resolver`). `*` matches one non-empty segment, `**` (at most one per pattern) zero or more segments, `{name}` one captured segment (meaningful in `bff_routes`; it never captures `.`, `..`, `%2F`, `%5C`, `%2E`, backslashes or control characters). Matching is linear (head and tail, no backtracking). Paths are limited to 2048 bytes and 64 segments, route names to 256 bytes and 64 segments; a longer request is refused with `414 route_too_long` before any exclusion matching. An invalid pattern (control characters, two `**`, over the limits) makes the server `misconfigured`. Every `published_exclusions` entry must be covered by `excluded_routes` (both relative to `api_mount`).

State: `$config->state($store)` is `secure`, `plain` (disabled) or `misconfigured`.

## Keys and check

```php
use Sealcomms\Keys\KeyGenerator;
use Sealcomms\Health\HealthCheck;

$transport = KeyGenerator::transportKey(); // ['secret', 'public_key', 'key_id', 'env']
$signing   = KeyGenerator::signingKey();   // print 'public_key': it is what clients pin
$bff       = KeyGenerator::bffSecret();    // base64url of 32 random bytes

$report = (new HealthCheck($config, $store))->run();
echo $report->render();      // key ids, BFF ids, store, parameters, problems, warnings, state
exit($report->exitCode());   // non-zero when misconfigured
```

Generators return values for printing only; nothing is stored and secrets never appear in reports.

## PSR-15 middleware

```php
use Nyholm\Psr7\Factory\Psr17Factory;
use Sealcomms\Config\Config;
use Sealcomms\Http\Attributes;
use Sealcomms\Http\SealcommsMiddleware;
use Sealcomms\Incident\ListenerDispatcher;
use Sealcomms\Server\SealcommsServer;
use Sealcomms\Store\RedisNonceStore;

$config = Config::fromEnv(getenv(), $isProduction, [
    'handshake_routes' => ['/api/v1/auth/login', '/api/v1/auth/password-reset'],
    'excluded_routes'  => ['/api/v1/webhooks/*'],
]);
$store  = new RedisNonceStore(new Predis\Client($redisUrl), 'app:');
$server = new SealcommsServer(
    $config,
    $store,
    $sessions,                              // your Sealcomms\Session\SessionBinding
    new ListenerDispatcher($incidentListener), // or any PSR-14 dispatcher
);
$factory    = new Psr17Factory();
$middleware = new SealcommsMiddleware($server, $factory, $factory, $factory, [
    'route_name_resolver' => fn ($request) => $request->getAttribute('route_name'),
]);
```

Mount the middleware on the API prefix (all requests under it, recommended), never only on the protected routes: the path limits and the `414 route_too_long` guard run before routing and exclusions, so they protect only the requests that reach the middleware. It:

- answers `GET details`, `POST handshake` and `POST client-incidents` itself (`serve_endpoints`, default on) and serves the sealed `incidents` endpoint;
- passes excluded routes, and everything while disabled, through untouched;
- on protected routes resolves the binding (handshake or session), selects the carrier, opens the payload within the ±1 minute window, checks the route and the BFF signature, registers the nonce, decrypts uploads into temporary files, replaces and re-normalizes the input, runs the host action, and seals the response (JSON or download segment);
- sends every sealed JSON response as HTTP 200, with the host status (204, 4xx, 5xx, ...) and the `response_headers` only inside the envelope;
- refuses HEAD on protected routes (`405 unsupported_method`), BFF route pairs outside `bff_routes` (`403 route_not_allowed`) and sessions used through another BFF client than the login (`403 client_mismatch`);
- refuses query names outside the portable grammar of SPEC 7.3 (`400 invalid_query`; e.g. `a.b`, `a b`, `a[b`);
- answers uploads refused by PHP limits with `413 payload_too_large` (size) or `400 upload_failed` (other receive errors), without an incident;
- rejects with the clear error body of SPEC 5.6 before the host action runs, emits the incident, and deletes temporary files on every exit path.

The host action sees the decrypted input as parsed body (and uploaded files for multipart). Request attributes: `Attributes::OPENED` (`OpenedRequest`), `Attributes::SESSION_ID`, `Attributes::HANDSHAKE_ROUTE`, `Attributes::VIA_BFF`, and on handshake routes `Attributes::BINDING`.

### Session binding

```php
use Psr\Http\Message\ServerRequestInterface;
use Sealcomms\Session\ResolvedSession;
use Sealcomms\Session\SessionBinding;

final class TokenBinding implements SessionBinding
{
    public function resolve(ServerRequestInterface $request): ?ResolvedSession
    {
        $token = $this->tokens->fromRequest($request);          // null when expired or revoked
        $binding = $token ? $this->decrypt($token->sealcomms_binding) : null; // null when undecryptable

        // A record stored before the bff_client field existed must resolve to null.
        return $binding === null ? null : new ResolvedSession((string) $token->id, $binding, (string) $token->user_id, $token->sealcomms_bff_client);
    }

    public function attach(string $sessionId, string $binding, ?string $bffClient): void { /* store encrypted with the session */ }

    public function confirm(ServerRequestInterface $request, string $sessionId): bool { /* the host authenticated this session */ }

    public function detach(string $sessionId): void { /* delete with the session */ }
}

// In the login action (a handshake route):
$sessions->attach($newTokenId, $request->getAttribute(Attributes::BINDING), $request->getAttribute(Attributes::BFF_CLIENT));
```

When the host resolves sessions from more than one credential, add `Http\ConfirmSessionMiddleware` after the host's authentication middleware (inside `SealcommsMiddleware`): it calls `confirm()` and refuses a mismatch with `401 missing_key` before the action runs.

### Other host hooks

| Hook | Interface | Default |
| --- | --- | --- |
| Nonce store | `Store\NonceStore` | `RedisNonceStore` (shared), `InMemoryNonceStore` (tests) |
| Rate limits (handshake, reports) | `RateLimit\RateLimiter` | `NonceStoreRateLimiter` on the nonce store |
| Input normalization | `Server\InputNormalizer` | `DefaultInputNormalizer` (trim, empty -> null); `NullInputNormalizer` |
| Download introspection | `Server\FileResponseInspector` / `DownloadSource` | 2xx attachment or non-empty body with a non-JSON content type (JSON-typed responses are never downloads); ETag header or SHA-256 of the content |
| Incidents | PSR-14 `EventDispatcherInterface` | `Incident\ListenerDispatcher` for `IncidentListener` instances |
| Incident state | `Incident\IncidentStateStore` | `FileIncidentStateStore` in a private (owner-only, mode 0700) directory under the system temp directory, shared by all PHP-FPM workers and independent of Redis; it refuses to start on a directory with other permissions or owner. `InMemoryIncidentStateStore` for long-running workers and tests |
| Clock | PSR-20 `ClockInterface` | `SystemClock` |

Incidents are `Incident\IncidentEvent` objects (`type`, `severity`, `state` raise/clear for state incidents, `verified`, `code`, `http_status`, `context`). Listener exceptions are swallowed and logged without context. State incidents keep their open state in the incident state store, so they work per request: a raise is emitted at most once a minute while open, and the first recovery emits one clear. `production_disable_attempt` is emitted at most once an hour.

The building blocks are public for adapters that do not use PSR-7 end to end: `DetailsService`, `HandshakeService`, `PayloadOpener`, `RouteBinding`, `ReplayGuard`, `ResponseSealer`, `UploadDecryptor`, `ClientIncidentService`, `ErrorResponder`.

## BFF signer

```php
use Sealcomms\Bff\BffSigner;

$signer = BffSigner::fromEnv(getenv()); // SEALCOMMS_BFF_CLIENT_ID, SEALCOMMS_BFF_SECRET
if (!$signer->isConfigured()) {
    // answer 503 misconfigured: never forward sealed requests without a valid secret
}

// $browserRequest: the incoming request; $apiRequest: the request the BFF sends to the API.
try {
    $apiRequest = $signer->sign($apiRequest, $browserRequest, $browserRequest->getMethod(), $browserRequest->getUri()->getPath());
} catch (Sealcomms\Bff\InvalidCarrierException) {
    return $signer->invalidPayloadResponse(); // clear 400 invalid_payload; the API is not called
}
// Incoming x-forwarded-* are read only from the BFF's own trusted proxies; the peer is appended to x-forwarded-for.
foreach (BffSigner::forwardedFrom($browserRequest, new Sealcomms\Net\TrustedProxies($bffTrustedProxies)) as $name => $value) {
    $apiRequest = $apiRequest->withHeader($name, $value);
}
```

For request bodies, `RequestSealer::sealBody()` follows the carrier rules of SPEC 8.5: form-encoded and JSON bodies become `data`, an untyped body must be strict JSON, only explicit non-JSON, non-form types (`text/plain`, `text/csv`, `application/octet-stream`, ...) go as raw sealed bodies, and anything else is refused (`Client\BodyCarrier`).

`sign()` takes the nonce from `x-sealcomms-proof`, the JSON body `request` or `x-sealcomms-nonce` (multipart), overwrites any incoming route headers, and adds none when the request carries no sealed payload. A carrier that is present but undecodable (bad base64, under 40 bytes, a nonce header that is not 24 bytes, multipart without `x-sealcomms-nonce`) throws `InvalidCarrierException`. Bodies, proof headers and response headers are forwarded untouched.

## PHP clients

`Client\DetailsDecider`, `Client\HandshakeVerifier`, `Client\RequestSealer`, `Client\ResponseOpener` and `Client\SessionSnapshot` implement the client checks of SPEC 8 for server-to-server callers and tests. Pinned keys come from build-time configuration (8.10). Unsigned answers are accepted only with no pins and `$dev = true` (last argument of `decide()` / `verify()`). `ResponseOpener` requires HTTP 200; read the host status and the sealed headers with `OpenedResponse::status()` / `headers()`; never trust wire headers. `PlainRouting::allowedUnder($apiBase, ...)` decides whether a route may be sent in plain (local and verified published exclusions, relative to the `apiBase` path; a path outside it is never plain).

## Security notes

- TLS remains mandatory; Sealcomms complements it.
- Nothing in this package logs keys, tokens, nonces, payloads, decrypted content, handshake ids or proof headers; incident contexts are filtered to the fields of SPEC 12.1 and paths lose their query. Do not add secrets in listeners.
- Use a shared Redis nonce store in production with persistence and `maxmemory-policy noeviction`; any store error fails closed (`503 replay_store_unavailable`).
- Handshake secrets are single use (atomic take) and stored encrypted with a key derived from the transport key.
- The reverse proxy must strip `x-sealcomms-client`, `x-sealcomms-route` and `x-sealcomms-route-signature` from browser requests, set the forwarding headers, and list the BFF in `SEALCOMMS_TRUSTED_PROXIES`.
- Set `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE=true` when browsers reach the API only through BFFs.
- Downloads: return file responses with a strong `ETag` (a storage version id is best) and a seekable stream with a known size, so each segment request reads only its range. Without a strong ETag the content is hashed once per request (local files: cached in the process while unchanged); a non-seekable or unsized stream is spooled to a temporary file for that request. Weak ETags are ignored.
- Redis key prefixes: the store applies its own `$prefix` to every key, including `EVAL` keys; a client-level prefix (predis `prefix` option, phpredis `OPT_PREFIX`) is applied by the client to commands and `EVAL` keys alike, so scripts and commands always use the same keys. A phpredis serializer or compression option is supported (values read by scripts are unpacked).
- Integration tests against a real Redis: `SEALCOMMS_TEST_REDIS=host:port composer test` (database 15; skipped when unreachable, default `127.0.0.1:6379`).
- PHP (`upload_max_filesize`, `post_max_size`) and web server limits apply to the encrypted size: 17 bytes per 64 KiB block plus multipart overhead.
- Responses served directly by the web server (`x-accel-redirect`, `x-sendfile`) are refused with `500 unsupported_response`.
- Store session bindings encrypted at rest; treat an undecryptable binding as absent.

Spec ambiguities and the readings chosen here are listed in [SPEC-FEEDBACK.md](SPEC-FEEDBACK.md).

## Tests

```bash
composer install
composer test
```

The suite loads every file of `sealcomms-spec/vectors` (through the `path` repository `../sealcomms-spec`, or `SEALCOMMS_VECTORS_DIR`) and adds behavioural tests of the server pipeline.

## License

MIT, see [LICENSE](LICENSE).
