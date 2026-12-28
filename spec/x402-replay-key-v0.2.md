# x402 replay key and identity split - v0.2 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-replay-key-v0.2` - **Spec id:** `CG-X402-REPLAY-KEY/2`
**Frozen bytes:** [`x402-replay-key-v0.2.json`](x402-replay-key-v0.2.json) - 219,412 bytes
**Digest:** `983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e`

> **Superseded for bcn-pay rows (2026-12-28).** Frozen bytes and the pinned
> 36/36 report stay untouched as history. bytecoinBCN-community's correction
> in [comment 8160821419](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8160821419)
> showed that a pending row stores the caller key (only refused rows do not),
> the invoice rule covers pending/sending/sent, a fresh key is blocked only by
> the same invoice, pending expires lazily on status/list/approve/fetch, only
> the owner CLI approves or rejects, and gave the exact audit hash-chain
> formula. Those corrections and the chain verifier are in
> [`x402-replay-key-v0.3`](x402-replay-key-v0.3.md).

Additive cut after two comments in x402 issue #4198:

- Selliksss's exact `requestFingerprint` from `#4930` at `e858720`, with the
  proposed field cut terms + route + payer
  ([comment 8122256405](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8122256405)).
- bytecoinBCN-community's documented bcn-pay audit event names and field names
  ([comment 8123981408](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8123981408)).

v0.1 (`x402-replay-key-v0.1.json`, `CG-X402-REPLAY-KEY/1`) stays frozen and
untouched at 105,181 bytes, sha256
`80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651`.

## The exact fingerprint string

For `request = { id, method, path, body, signatureBytes, terms, verifiedPayer,
assertedPayerHeader }`, the terms-and-route preimage is:

```text
JSON.stringify([terms.scheme, terms.network, terms.asset.toLowerCase(),
  terms.amount, terms.payTo.toLowerCase(), method.toUpperCase(), path])
```

Pinned example (method GET, path `/paid/resource-a`, amount `"10000"`):

```text
["exact","eip155:84532","0x036cbd53842c5426634e7929541ec2318f3dcf7e","10000","0xabcdef0123456789abcdef0123456789abcdef01","GET","/paid/resource-a"]
```

sha256 `38ae0c19733bb23386be04935851eb0ebedd06da5665eca1306a5a278733c507`.

Python uses `json.dumps(list, separators=(",", ":"))` so both legs hash the
same UTF-8 bytes. Every seller row prints `termsRoutePreimage`,
`termsRouteFingerprint`, `termsRoutePayerPreimage`,
`termsRoutePayerFingerprint`, `signedBytesFingerprint` and `bodySha256`.

## Four identity modes

| Mode | Fingerprint compared | Legitimate re-sign | Second wallet, same terms | Different body, same terms+payer |
| --- | --- | --- | --- | --- |
| `signed_bytes` | `sha256(signatureBytes) + ":" + sha256(body)` | **409** (refused; defect row) | 409 | 409 |
| `terms_route` | `sha256(#4930 terms+route)` | replay | **replay** (serves first body; defect row) | **replay** (serves first body; defect row) |
| `terms_route_payer` | `sha256(#4930 terms+route+payer)` | replay | 409 | **replay** (serves first body; defect row) |
| `terms_route_payer_body` | `sha256(#4930 terms+route+payer) + ":" + sha256(body)` | replay | 409 | 409 |

Notes that are graded, not hidden:

- `amount` keeps its JSON type. `"10000"` and `10000` are different preimages.
- EVM `0x` + 40 hex payer is lower-cased; any other payer encoding is compared
  exactly and never lower-cased.
- Payer in payer modes must be the verified payer from the payment payload.
  An `assertedPayerHeader` alone fails closed with `PAYER_NOT_VERIFIED` and
  `PAYER_HEADER_IGNORED`.
- The cache key is `id + "|" + method + " " + path`; a different method or path
  is 409 request binding mismatch before identity is checked.
- Signed bytes still answer a separate question: who may collect the response
  during the TTL. The identity mode answers whether this is the same purchase
  or the same payer.

## bcn-pay audit reader (`side: "bcn_audit"`)

Input: `{ side: "bcn_audit", requestKey, events[], retry?, noopChecks? }`.
Only the five documented path events are read:

| Event | Required fields (plus `time`, `prev`, `h`, `id`) | Caller mapping |
| --- | --- | --- |
| `refused` | `address`, `amount`, `why`, `reason` | pre-authorization rule refusal, row stored without caller key, key stays `free` |
| `pending` | `address`, `amount`, `why`, `reason` | waits for owner; conservative hold `pending_owner`; unresolved, fresh key blocked |
| `sent` | `address`, `amount`, `fee`, `tx`, `by` | `sent_unsettled`, counted, reconcile required, tx printed |
| `failed` `unknown: true` | `why`, `tx`, `unknown` | stays `sending`, counted, reconcile required |
| `failed` `unknown: false` | `why`, `tx`, `unknown` | `failed_bound`, not counted, key stays bound, fresh key allowed |
| `reconciled` `status: "sent"` | `why`, `status`, `tx` | `settled`, counted, reconcile cleared |
| `reconciled` `status: "failed"` | `why`, `status`, `tx` | `released_failed`, not counted, key stays bound, fresh key allowed |

- `time` must be UTC to the second (`YYYY-MM-DDTHH:MM:SSZ`); malformed documented
  events grade `audit_event_malformed` with a named `AUDIT_<i>_...` issue.
- Other events in the same log (`fetch`, `approval`) are ignored and counted in
  `ignoredEvents`.
- `refused` after a held key fails closed. `reconciled` without a sending row
  fails closed.
- `prev` and `h` are required on every path event and printed as present, but
  `auditHashChainVerified` is always `false`: the chain formula was not supplied.
- A check that changes nothing writes no event. `noopChecksVisibleInLog` is `0`
  and `pollCountRecoverableFromLog` is `false`, so the log cannot show how often
  a held row was asked about.
- **No real held sequence is claimed.** `realHeldSequence` is `false` on every
  row; the rows encode documented event names and field names only.
- bcn-pay's records hold no payer; the payer-keyed fingerprint has no
  counterpart there, and no post-authorization refusal row is claimed for it.

## Vectors (36)

Seller (23): `terms-route-exact-e858720-fingerprint-string`,
`signed-bytes-only-refuses-legitimate-resign`,
`terms-route-allows-legitimate-resign`,
`terms-route-payer-allows-legitimate-resign`,
`terms-route-payer-body-allows-legitimate-resign`,
`terms-route-serves-second-wallet-same-terms`,
`terms-route-payer-conflicts-second-wallet-same-terms`,
`terms-route-payer-body-conflicts-second-wallet-same-terms`,
`signed-bytes-replays-different-terms-same-signature-bytes`,
`terms-route-payer-replays-different-body-same-terms-payer`,
`terms-route-payer-body-conflicts-different-body`,
`signed-bytes-conflicts-different-body`,
`terms-route-payer-checksum-and-lowercase-payer-same`,
`terms-route-payer-base58-payer-case-sensitive`,
`terms-route-amount-string-vs-number-differ`,
`terms-route-payer-header-only-is-not-verified`,
`terms-route-payer-route-change-is-409-request-binding`,
`terms-route-payer-terms-change-is-409-identity-mismatch`,
`ttl-expired-terms-route-stores-new-row`,
`first-use-verified-terms-route-payer-stores-row`,
`unverified-terms-route-payer-cannot-occupy-id`,
`terms-route-amount-boolean-invalid`,
`terms-route-payer-missing-terms-invalid`.

bcn-pay audit (13): `bcn-audit-refused-rule-refusal-frees-key`,
`bcn-audit-pending-holds-unresolved-key`,
`bcn-audit-failed-unknown-true-stays-sending`,
`bcn-audit-failed-unknown-false-wallet-code-failed-bound`,
`bcn-audit-sent-then-reconciled-sent-settles`,
`bcn-audit-sending-reconciled-failed-releases-still-bound`,
`bcn-audit-noop-checks-write-no-event`, `bcn-audit-other-events-ignored`,
`bcn-audit-missing-reason-is-malformed`,
`bcn-audit-invalid-time-is-malformed`,
`bcn-audit-hash-chain-fields-not-verified`,
`bcn-audit-refused-after-pending-is-malformed`,
`bcn-audit-reconciled-without-sending-is-malformed`.

## Files and checks

- Packet: `spec/x402-replay-key-v0.2.json` - 219,412 bytes, sha256
  `983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e`.
- Node leg: `packages/x402/replay-key-v02.mjs`.
- Python leg: `implementations/python/x402_replay_key_v02.py` (stdlib only).
- Sync guard: `scripts/x402-replay-key-v02-sync.mjs`.
- Tests: `test/integrations/x402-replay-key-v02.test.mjs`.
- Report: `docs/x402-ISSUE-4198-FINGERPRINT-SPLIT-2026-12-27.md`.

Both legs print a canonical JSON report (sorted keys): 36/36, 128,152 bytes,
report sha256
`544e86ce861bbb35656e4e4e99dc9773e6cf4fa5bd8bd12d70245e7e33b85195`,
byte-identical across Node and Python. Guard 3/3.

## Boundary

Offline grader over caller-supplied seller requests/prior rows and
caller-supplied audit-log lines. No SQLite database, wallet, HTTP server,
replay cache, node or chain lookup, payment or debit is performed. PR #4930 and
bcn-pay are named from the thread and are not run or re-verified here. No real
held sequence was supplied; the audit hash chain is not recomputed. No
partnership, endorsement or adoption is claimed. `VERIFIED != SAFE`;
`PASS != SAFE`.
