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
