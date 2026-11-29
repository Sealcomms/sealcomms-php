# Feedback on `sealcomms-v1`

Points where SPEC.md was ambiguous, silent or slightly inconsistent, found while implementing `sealcomms-php` against draft 1.1.0.

**Status: all items are resolved in SPEC draft 1.2.0** (see `sealcomms-spec/CHANGES-1.2.md`). Items 1–16 and 18–20 ratify the reading this package already implemented. Item 17 was changed by the spec and the package now follows the new rule. One more change came from the spec itself: sealed JSON responses always travel as HTTP 200.

| # | Topic | Resolution in 1.2.0 | Package |
| --- | --- | --- | --- |
| 1 | Trailing slashes (6.8) | Every trailing `/` is removed; a path made only of slashes becomes `/` (vectors `query.json` `paths`). | Resolved, unchanged |
| 2 | `secure` without a signing key | `signing_key_id: ""`, `signing_keys: []`, no statement; unsigned answers need no pins and `dev: true`. | Resolved; client helpers take a `dev` flag |
| 3 | `misconfigured` clear | The library never emits it; the host clears it. Under PHP-FPM, "once per process" means once per request. | Resolved, unchanged |
| 4 | Report rate-limit ranges | Integers >= 1. | Resolved, unchanged |
| 5 | `SEALCOMMS_REQUIRE_SHARED_STORE` parsing | Parsed like `SEALCOMMS_ENABLED`. | Resolved, unchanged |
| 6 | `explicitly_false` and integers | Only booleans and strings are interpreted. | Resolved, unchanged |
| 7 | Invalid trusted-proxy entries | Ignored with a warning. | Resolved, unchanged |
| 8 | Endpoint path validation | Invalid, unknown or duplicate endpoints make the server `misconfigured`. | Resolved, unchanged |
| 9 | Carrier selection steps 3/5 | Rewritten as implemented. | Resolved, unchanged |
| 10 | Envelope fields vs carrier | `file_manifest` / `plain_body` as implemented (vectors `manifest_check`). | Resolved, unchanged |
| 11 | Missing `segment` | Means 0; a non-integer is `segment_out_of_range` (vectors `segment_bounds`). | Resolved, unchanged |
| 12 | Extra multipart text fields | Dropped. | Resolved, unchanged |
| 13 | Report `422`/`429` bodies | `{"error":"invalid_report"}` / `{"error":"rate_limited"}`; every attempt counts; a limiter store failure is `503 replay_store_unavailable`. | Resolved, unchanged |
| 14 | Reported code in the context | `context.reported_code`; event `code` = reported code. | Resolved, unchanged |
| 15 | `handshake.public_key` types | Absent, `null` or `""` -> `handshake_required`; anything else invalid -> `handshake_invalid`. | Resolved, unchanged |
| 16 | `password_fields` depth | At any depth. | Resolved, unchanged |
| 17 | JSON-typed 2xx with an invalid body | Never a download: sealed with `data` = the body as a JSON string. | Resolved; behaviour changed |
| 18 | Download response headers | Stripped list ratified. | Resolved, unchanged |
| 19 | Login `server_time` | Config key `handshake_server_time` (default true). | Resolved; option renamed |
| 20 | Forwarded host/proto lists | First entry; client IP walks `x-forwarded-for` from the right. | Resolved, unchanged |

Also changed in 1.2.0 and implemented:

- Sealed JSON responses use HTTP 200 and the host status lives only in the envelope.
- A BFF answers undecodable carriers with a clear `400 invalid_payload`.

## Open points found while implementing 1.3.0

1. **Global handshake cap (5.2).** Counting "issued and not consumed" exactly needs a counter per handshake lifetime. This package keeps an estimate: the handshakes issued in the current and previous TTL windows (atomic counters in the nonce store, through the new `NonceStore::increment()`), minus the consumed ones, which are decremented in the current window. Consumed handshakes therefore free capacity a little late. Suggest allowing an estimate explicitly, or defining the counting window.
2. **State incidents per request (12.2, e2e B1/B2).** "Raised by every failing occurrence" is noisy without shared state, and a clear needs to know what was raised. Implemented:
   - The open state is kept in a shared `IncidentStateStore`. The default is a local directory, because 12.3 says this must not depend on the nonce store.
   - A raise is emitted at most once per 60 s while the incident is open (configurable; 0 = every occurrence, the literal reading).
   - The first recovery after a raise emits exactly one clear.
   - `production_disable_attempt` is emitted at most once per hour across requests.
   - Suggest ratifying a throttled raise, or stating that hosts dedupe.
3. **Uploads refused by PHP (e2e O1).** A part over `upload_max_filesize`, or a body over `post_max_size`, is not tampering, but 11.1 offers only `file_invalid` (an incident). Implemented two codes outside 11.1, with no incident:
   - `413 payload_too_large`: `UPLOAD_ERR_INI_SIZE`, `UPLOAD_ERR_FORM_SIZE`, or `CONTENT_LENGTH` over `post_max_size`.
   - `400 upload_failed`: the other PHP receive errors (partial, no temporary directory, cannot write, extension).

   Clients that do not know them show `sealcomms.generic`. Suggest adding both to 11.1, with the message key `sealcomms.file`.
4. **Response headers on downloads (5.5, 6.9).** The descriptor envelope has `headers` too. Implemented: allowlisted headers are sealed there as well, except those the download table strips (`content-disposition` and the others; name and size are in the descriptor).
5. **Eviction-policy check cost (4.5).** The check reads `CONFIG GET maxmemory-policy`, which costs one Redis round trip per request under PHP-FPM. The Redis store caches it per instance; adapters may cache it longer.
6. **`HEAD` before carrier selection (7.1).** Implemented in the order given, after the key is resolved. A `HEAD` on a handshake route therefore burns the handshake.

## Open points found while implementing 1.4.0

1. **Nanosecond ctime (9.5, decision 64).** PHP's `stat()` has no nanosecond `ctime`, so `device + inode + size + ctime-ns` cannot be built. Implemented instead:
   - Use the host-provided tag (version id or strong ETag) when there is one.
   - Otherwise use a content digest, computed at most once per request.
   - For local files the digest is cached in the process, but only when neither mtime nor ctime is within the last 2 s. Any later write moves ctime past the cache key.
   - Weak ETags are ignored.
2. **Prefix buckets: decrement on consumption (5.2).** The issue window and the bucket list are stored beside the handshake under `sealcomms:handshake:{hash}:buckets`. Consumption therefore decrements exactly the counters it incremented. Expiry is covered by the two-window counter TTL.
3. **Coverage check (4.5, decision 65).** Implemented as in the reference verifier. A published pattern is covered when it is one of the server's path patterns, or a literal path matched by one of them. Name patterns are ignored.
4. **Route names over the limits.** The middleware refuses a resolved route name longer than 256 bytes or 64 segments with `414 route_too_long`, as it does for paths.
5. **phpredis prefix and N3.** Against Redis 7 with phpredis 6.3.0, `OPT_PREFIX` *is* applied to the declared `EVAL` keys (`EVAL "return KEYS[1]"` with key `k` returns `<prefix>k`). Prefixing them again in code, as the review suggested, made `take` miss the key written by `SET`; the real-server test caught this. The store therefore relies on the client for its own prefix (predis behaves the same) and applies only its own `$prefix` in code. Suggest correcting N3 in the spec notes: the risk is a double prefix, not a missing one. Separately, a phpredis serializer (`OPT_SERIALIZER`) changes values written by `SET` but not script results, so the store unpacks values read by scripts.

## Implementing 1.4.1 (and third-review R4)

1. **Default incident state directory.** A predictable shared temporary path lets another local user pre-create it, and a store that refuses foreign directories would then block startup. The resolution implemented:
   - An explicit `incident_state_dir` must be private, otherwise startup fails.
   - Without it, the per-user candidates are tried in order: `$XDG_RUNTIME_DIR`, then `$HOME/.cache`, then `<temp>/sealcomms-<uid>`. A candidate that is not private (pre-created by someone else) is skipped, never used.
   - If no candidate works, the state stays in memory and a warning is logged.
   - Startup is never blocked by a foreign directory. Suggest that the spec recommend an explicit directory in production.
2. **Claim race in the file state store (R4).** Claims and releases now hold an exclusive `flock()` on a per-key lock file. The check of an expired key and its rewrite (temporary file plus `rename()`) cannot interleave, and a test with 10 processes shows exactly one winner.
3. **ext-posix missing.** The owner cannot be verified, so the store refuses the directory unless `incident_state_trust_owner` is set.

## Implementing 1.4.2

- `api_mount` is the spec key; the earlier `mount_path` stays a deprecated alias. The mechanism endpoints are also treated as relative to the mount: a request outside it is never a details, handshake or incident endpoint. The middleware should be mounted on the API prefix anyway (1.4.1, R3).

## Final review L-B

- The temporary-directory candidate for incident state is now `<temp>/sealcomms-<uid>-<tag>`, where `<tag>` is the first 24 hex characters of `HMAC-SHA256(transport secret key, "sealcomms-v1/incident-state-dir|" uid "|" scope)`. Only a holder of the transport key can predict it, so another local user cannot pre-create it.
- When no private location works, the server keeps the state in memory and raises a new incident, `incident_state_unavailable` (medium, not a state incident). This type is outside the catalog of SPEC 12.2; suggest adding it, or naming the class of operational warnings.
