# x402 replay key and refusal gate - v0.1 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-replay-key-v0.1` - **Spec id:** `CG-X402-REPLAY-KEY/1`
**Frozen bytes:** [`x402-replay-key-v0.1.json`](x402-replay-key-v0.1.json) - 105,181 bytes
**Digest:** `80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651`

First cut of the two boundaries discussed in x402 issue #4198 after the
Bytecoin `bcn-pay` data point
([comment 8073141409](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8073141409)),
Selliksss's refusal split
([comment 8077679913](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8077679913))
and minia2auk's request-binding replay finding
([comment 8094935308](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8094935308)):
a caller-side local `request_key` that must be freed by a pre-authorization
refusal and must stay bound by a refusal that arrives when an authorization
exists, and a seller-side `payment-identifier` replay gate that binds the cache
to the request and the proof. Additive: the idempotency/reservation packet
(`x402-idempotency-reservation-v0.1`, `CG-X402-IDEM/1`), the settlement packets
and the wallet-send-hold packet are untouched.

## Files

- Packet: `spec/x402-replay-key-v0.1.json` - 105,181 bytes, sha256
  `80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651`.
- Node leg: `packages/x402/replay-key.mjs`.
- Python leg: `implementations/python/x402_replay_key.py` (stdlib only).
- Sync guard: `scripts/x402-replay-key-sync.mjs`.
- Tests: `test/integrations/x402-replay-key.test.mjs` (6).
- Report: `docs/x402-ISSUE-4198-REPLAY-KEY-2026-12-27.md`.

## Caller side (`side: "caller"`)

Input: `{ side, requestKey, events[], retry?: { requestKey: "same" | "fresh" } }`.
The key is local to one owner and one agent database and never travels to the
seller (`keyScope` prints on every row). Events are applied in list order:

| Event | Valid from | Result |
|---|---|---|
| `refusal` with `authorizationExists: false` | `free` only | key stays `free`; `refusalClass: pre_authorization`; same-key retry is `fresh_attempt_allowed` |
| `refusal` with `authorizationExists: true` | `bound` only | `post_authorization_refusal_pending`; amount counted; reconcile required; key stays bound; any other name (`over_limit`, `denied`, `facilitator_declined`) is still post-authorization |
| `bind` | `free` only | `bound`, 1 payment, key bound before the transaction is built |
| `wallet_error` with non-empty `errorCode` | `bound` only | `failed_bound`; not counted; key stays bound; fresh key required for a new payment |
| `wallet_error` without a non-empty `errorCode` | `bound` only | unknown send: `sending`, counted, reconcile required (text ignored) |
| `no_answer` | `bound` only | `sending`, counted, reconcile required, hash printed |
| `accepted` | `bound` only | `accepted`, counted, key held |
| `settled` | `bound` or `accepted` | `settled`, counted, same-key replay returns existing state |
| `reconcile` `found` | `sending` or `post_authorization_refusal_pending` | `settled`, counted, reconcile cleared |
| `reconcile` `not_found_after_wait` | `sending` or `post_authorization_refusal_pending` | `released_failed`, not counted, key stays bound, fresh key required |

Retry outcomes against the final state: `free` -> `fresh_attempt_allowed`;
`failed_bound` / `released_failed` / `settled` -> `replay_existing_state` for
the same key, `fresh_key_can_start_new_payment` for a fresh key; `bound` /
`sending` / `accepted` / `post_authorization_refusal_pending` ->
`replay_existing_state` for the same key, `blocked_unresolved_payment` for a
fresh key. `keyReusable` is true only in `free`. `newPaymentRule` is
`same_key_allowed`, `fresh_key_required`, or `blocked_while_unresolved`.
Malformed events and impossible orderings (broadcast or authorization without
a bound key, refusal missing `authorizationExists`, bind on a non-free key,
wallet event on a non-bound key) grade `event_malformed` and fail closed.

## Seller side (`side: "seller"`)

Input: `{ side, cacheMode, request{ id, method, path, body, signatureBytes },
verification, prior|null, policy{ replayTtlSeconds, unknownTxChecks{ used,
limit } } }`.

Printed on every row: `sellerScope: { payerIdentity: "bound_to_proof",
replayPathRecoversSigner: false, idNamespace: "paid_transaction_plus_caller_id",
rowWrittenAfterVerifiedAndDebited: true }`.

- `request_bound`: key = `id + "|" + method + " " + path`, fingerprint =
  `sha256(signatureBytes) + ":" + sha256(body)`. Same id and same key and same
  fingerprint within the TTL -> `replay_hit_request_and_fingerprint_matched`,
  stored response served, `replay: true`, `debitedUnits: 0`,
  `signerRecoveredOnReplay: false`, `payerOnReplay: "bound_to_proof"`. Same id
  with a different method/path -> `conflict_409_request_binding_mismatch`.
  Same method/path with different body or signature bytes ->
  `conflict_409_fingerprint_mismatch`. Both are HTTP 409 with no stored body.
- `payment_id_only` (the published quickstart shape): identical request ->
  `id_only_cache_hit_unbound`; differing request ->
  `id_only_cache_serves_cached_body_for_different_request` (defect row: the
  stored body is served with `requestBindingChecked: false`,
  `fingerprintChecked: false`, `responseMatchesRequest: false`).
- TTL boundary: `ageSeconds < replayTtlSeconds` active; `ageSeconds >=
  replayTtlSeconds` expired (`replayExpired: true`, stored body not served).
- No active prior row: `verified` -> `first_use_verified_store_row_after_debit`
  (row written, 1 unit debited, 200); `unknown_transaction` under the check
  limit -> `unknown_transaction_rejected` (402, one check performed);
  at/over the limit -> `rate_limited_unknown_tx_check` (429, no check
  performed); `invalid` -> `invalid_payment_rejected` (402, no row, no debit).
- Prior row with a different id is not a replay for this request; the request
  takes the verification path.

## Vectors (34)

Caller (21): `pre-auth-limit-refusal-frees-key`,
`pre-auth-unknown-recipient-refusal-frees-key-fresh`, `empty-events-key-free`,
`refusal-then-same-key-binds-and-sends`, `post-auth-refusal-keeps-key-bound`,
`policy-named-refusal-after-authorization-keeps-key-bound`,
`post-auth-refusal-fresh-key-blocked`,
`wallet-error-fails-record-keeps-key-bound`,
`wallet-error-then-fresh-key-can-pay`,
`wallet-error-text-without-code-is-unknown-send`,
`no-answer-stays-sending-counts-reconciles`, `no-answer-fresh-key-blocked`,
`broadcast-without-bound-key-is-malformed`,
`authorization-without-bound-key-is-malformed`,
`refusal-missing-authorization-exists-is-malformed`,
`accepted-holds-key-and-replays-state`,
`settled-duplicate-returns-stored-state`,
`settled-fresh-key-can-start-new-payment`, `sending-reconcile-found-settles`,
`reconcile-not-found-after-wait-fails-key-stays-bound`,
`reconcile-found-after-post-auth-refusal-settles`.

Seller (13): `request-bound-replay-same-request-returns-stored`,
`request-bound-same-id-different-signature-bytes-is-409`,
`request-bound-same-id-different-path-is-409`,
`request-bound-same-id-same-path-different-body-is-409`,
`request-bound-same-id-different-method-is-409`,
`id-only-cache-serves-cached-body-for-different-request`,
`id-only-cache-same-request-is-unbound-hit`, `ttl-before-expiry-replays`,
`ttl-at-expiry-misses-then-unknown-tx-rejected`,
`first-use-verified-stores-row-after-debit`,
`unverified-payment-cannot-occupy-id`,
`unknown-transaction-check-rate-limited`,
`unknown-transaction-check-under-limit-rejected`.

## Checks run

Both legs run the frozen 34-vector packet and print one canonical JSON line
with sorted keys: 34/34, 57,896 bytes, report sha256
`ced8118cc78eb59f623f9f93686d08e28afeebfa19407f9a30ebecf7653004fb`. Node and
Python output are byte-identical. The guard checks `packet_digest`,
`packet_shape`, `runtime_parity`: 3/3. Tests: 6/6, including a mutated
expectation that fails both legs and the guard. Summary: 21 caller rows
(3 pre-authorization refusals, 4 post-authorization refusals, 10 replay states,
5 fresh attempts allowed, 3 blocked unresolved) and 13 seller rows (4 HTTP 409
conflicts, 4 replay hits, 1 defect row, 1 row written, 1 rate-limited, 4 stored
bodies served); 0 automatic checks; 34 rows with `textIgnored: true`.

## Boundary

Caller-supplied lifecycle events and one supplied seller request/prior row.
No SQLite `BEGIN IMMEDIATE` transaction, wallet, HTTP server, replay cache,
node or chain lookup, payment or debit is performed. `bcn-pay`, PR #3218 and
PR #4930 are named from the thread and are not run or re-verified here. The
caller key is local and never sent to the seller; the seller replay path binds
to the proof, not to an inferred payer. `VERIFIED != SAFE`; `PASS != SAFE`.
