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
