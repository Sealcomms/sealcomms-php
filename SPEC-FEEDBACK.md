# Feedback on `sealcomms-v1` (SPEC draft 1.1.0)

Points where SPEC.md is ambiguous, silent or slightly inconsistent, found while implementing `sealcomms-php`. For each one, the reading this package implements is given; where a choice was needed, the more conservative (fail-closed) one was taken. All vectors pass with these readings.

## Ambiguities

1. **Trailing slashes (6.8).** "trailing `/` removed unless the path is `/`" reads as one slash; `tools/verify-vectors.php` strips all trailing slashes (`rtrim`). Implemented: strip all trailing slashes (`/a//` -> `/a`, `//` -> `/`), as the verifier does. Suggest stating "all trailing `/`".

2. **`secure` state without a signing key (5.1, 8.2).** Outside production the signing key may be empty, but `signing_key_id` is listed for `secure`, and 8.2 step 1 makes a client `UNAVAILABLE` when it is not a string, so a dev-mode client could never reach `SECURE`. Implemented: `signing_key_id: ""` and `signing_keys: []` in that case, no `statement`. Clients with pinned keys still refuse it (`details_signature`). Suggest specifying the value.

3. **Recovery signal of the `misconfigured` state incident (12.2).** Only `replay_store_unavailable` has a defined clear. Configuration is immutable for a process, so the library never sends `misconfigured`/`clear`; the host decides (e.g. a configured process starting). Related: "once per process start" for `production_disable_attempt` means once per request under PHP-FPM.

4. **Ranges of `SEALCOMMS_PRELOGIN_REPORTS_PER_MINUTE` and `SEALCOMMS_SESSION_REPORTS_PER_MINUTE` (4.1).** No range is given. Implemented: integer >= 1; anything else is `misconfigured` (4.5 rule 6).

5. **Parsing of `SEALCOMMS_REQUIRE_SHARED_STORE` (4.1).** Not specified. Implemented like `SEALCOMMS_ENABLED`: only an explicit false (`false`, `0`, `off`, `no`, boolean false) turns it off, and only outside production.

6. **`explicitly_false` and integers (4.4).** The definition covers booleans and strings only, so an integer `0` passed by an adapter keeps encryption ON. Implemented literally. Adapters should pass the raw environment string.

7. **Invalid `SEALCOMMS_TRUSTED_PROXIES` entries.** 4.5 does not list them. Implemented: ignored with a warning (trusting fewer peers is the safe side), not `misconfigured`.

8. **Endpoint path validation.** 4.5 does not cover the `endpoints.*` keys. Implemented: a path that is not absolute, contains `?` or `*`, is unknown or duplicates another endpoint makes the server `misconfigured` (the mechanism cannot work with it).

9. **Carrier selection steps 3 and 5 (7.2.1).** Step 3 already catches every structured body, so step 5 only matters for an empty body. Implemented: a non-empty JSON or form body without a valid carrier is `plain_body`; a body-carrying method with a structured content type and an empty body is `plain_body`; everything else without a proof header is `missing_proof` (including a non-empty `text/plain` body). A `multipart/form-data` request without a `request` field is always `plain_body`.

10. **Envelope fields that do not match the carrier.** Not specified. Implemented: `files` outside the multipart carrier and `body` without a raw body are `file_manifest`; a proof-header request with a body but without `body` in the envelope (or with GET/HEAD/DELETE) is `plain_body` (as 7.2.1 step 4 says).

11. **Download without `segment` (9.5).** Not specified. Implemented: a missing `segment` means segment 0; a non-integer `segment` is `segment_out_of_range`.

12. **Extra multipart text fields.** Only `request` is defined. Implemented: other text fields are dropped; the host input is exactly `data`.

13. **Bodies of `422`/`429` on the incident endpoints (5.3, 5.4).** Not specified. Implemented: `{"error":"invalid_report"}` and `{"error":"rate_limited"}` (sealed on 5.4). Every attempt, valid or not, counts toward the limit; a failure of the store behind the rate limiter answers `503 replay_store_unavailable`.

14. **Context key for the reported code (5.4).** "with the reported code in its context" names no key. Implemented: `context.reported_code`, plus `code` of the event set to the reported code. The context `path` is the reported path without its query.

15. **`handshake.public_key` of a wrong type (7.7 step 3).** Implemented: absent, `null` or empty is `handshake_required`; any other non-base64 or non-32-byte value (including non-strings) is `handshake_invalid`.

16. **`password_fields` depth (7.6).** Implemented: a key with one of these names is left untouched at any nesting depth.

17. **2xx response with a JSON content type but an invalid JSON body (7.5).** Read literally ("non-empty body is not JSON"), it is a download. Implemented literally.

18. **Download response headers (5.5, 9.5).** Host headers are not mentioned. Implemented: host headers are kept except `content-*`, `transfer-encoding`, `content-disposition`, `content-range`, `accept-ranges`, `etag` and `last-modified`, since name, size and etag travel inside the sealed descriptor.

19. **Login `server_time` (7.7 step 7).** SHOULD. Implemented as an option (default on): a 2xx object response of a handshake route without `server_time` gets one.

20. **`x-forwarded-host` / `x-forwarded-proto` lists (13.3).** Implemented: the first entry is used. The client IP walks `x-forwarded-for` from the right, skipping trusted proxies.

## Suggestions

- State explicitly that the session-incidents endpoint (5.4) is never a handshake route and that its rate limit key is the session id.
- Give `segment_out_of_range` and `file_manifest` vectors at the procedure level (they are only covered by behaviour today).
