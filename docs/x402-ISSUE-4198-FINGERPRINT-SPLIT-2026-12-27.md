# x402 issue #4198 - fingerprint split and bcn-pay audit rows (v0.2)

**Target:** [x402-foundation/x402#4198](https://github.com/x402-foundation/x402/issues/4198)
**Comments:** Selliksss exact `requestFingerprint` and terms+route+payer cut in [8122256405](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8122256405); bytecoinBCN-community audit event names and field names in [8123981408](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8123981408)
**Date:** 2026-12-27
**Status:** additive frozen packet + dual-leg implementation; offline, caller-supplied records only

> **Superseded for bcn-pay rows:** see
> [bcn-pay pending mapping and audit hash-chain correction (v0.3)](x402-ISSUE-4198-BCN-AUDIT-CORRECTION-2026-12-28.md).
> This v0.2 packet and its pinned 36/36 report stay frozen untouched; the
> correction is in `spec/x402-replay-key-v0.3.json` (`CG-X402-REPLAY-KEY/3`).
**Boundary:** no SQLite transaction, wallet, HTTP server, replay cache, node or chain call, payment or debit. PR #4930 and bcn-pay are named from the thread and not run or re-verified here. No real held sequence is claimed, and the audit hash chain is not recomputed. No partnership, endorsement or adoption is claimed. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What the two comments settled

Selliksss sent the exact string from `#4930` at `e858720`, not a description:

```text
sha256(JSON.stringify([accepted.scheme, accepted.network,
  accepted.asset.toLowerCase(), accepted.amount,
  accepted.payTo.toLowerCase(), method.toUpperCase(), path]))
```

It binds payment terms and the route, not the payer and not the signed bytes.
Signed bytes answer who may collect the response; terms plus route answer
whether this is the same purchase. Each is incomplete alone:

- signed bytes alone refuses a legitimate retry that re-signs over identical
  terms after a lost response, because an EIP-3009 nonce is single use;
- terms alone serves the first request's body to a second wallet that signed
  the same terms, because nothing names a payer.

Selliksss proposed cutting terms + route + payer as its own vector and offered
the normalized string if `#4930` lands a different list.

bytecoinBCN-community gave the exact bcn-pay audit event and field names on
this path, said there is no real held sequence (unit tests only), said a rule
refusal is stored without the caller key, said bcn-pay has no
post-authorization refusal of its own, said a check that changes nothing writes
no event, and said no bcn-pay x402 record holds a payer.

## 2. What CoreGuard added (v0.2)

New frozen packet `x402-replay-key-v0.2` (`CG-X402-REPLAY-KEY/2`), additive to
v0.1 (`x402-replay-key-v0.1`, `CG-X402-REPLAY-KEY/1`), which stays frozen at
105,181 bytes, sha256
`80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651`.

Files:

- Packet: `spec/x402-replay-key-v0.2.json` - 219,412 bytes, sha256
  `983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e`.
- Pointer doc: `spec/x402-replay-key-v0.2.md`.
- Node leg: `packages/x402/replay-key-v02.mjs`.
- Python leg: `implementations/python/x402_replay_key_v02.py` (stdlib only).
- Sync guard: `scripts/x402-replay-key-v02-sync.mjs`.
- Tests: `test/integrations/x402-replay-key-v02.test.mjs` (8).

### 2.1 Exact preimage, printed and pinned

Every seller row prints `termsRoutePreimage`, `termsRouteFingerprint`,
`termsRoutePayerPreimage`, `termsRoutePayerFingerprint`,
`signedBytesFingerprint` and `bodySha256`. Pinned example:

```text
["exact","eip155:84532","0x036cbd53842c5426634e7929541ec2318f3dcf7e","10000","0xabcdef0123456789abcdef0123456789abcdef01","GET","/paid/resource-a"]
```

sha256 `38ae0c19733bb23386be04935851eb0ebedd06da5665eca1306a5a278733c507`.
With payer `0x1111111111111111111111111111111111111111` appended:
`ac36e0a546504dfe9311b9543d0d02b283a1f3e7bbee3c79e3655b1e4f414d98`.
Python uses `json.dumps(list, separators=(",", ":"))`; Node and Python hash
the same bytes.

Normalization choices are explicit and tested: `amount` keeps its JSON type
(`"10000"` != `10000`); EVM `0x` + 40 hex payer is lower-cased, other payer
encodings are compared exactly; payer must be the verified payer from the
payment payload, never an asserted header.

### 2.2 Four identity modes over one prior row

| Mode | Fingerprint compared | Legitimate re-sign | Second wallet, same terms | Different body, same terms+payer |
| --- | --- | --- | --- | --- |
| `signed_bytes` | `sha256(sig) + ":" + sha256(body)` | **409, refused** (defect row) | 409 | 409 |
| `terms_route` | `sha256(#4930 terms+route)` | replay | **replay, serves first body** (defect row) | **replay, serves first body** (defect row) |
| `terms_route_payer` | `sha256(#4930 terms+route+payer)` | replay | 409 | **replay, serves first body** (defect row) |
| `terms_route_payer_body` | `sha256(#4930 terms+route+payer) + ":" + sha256(body)` | replay | 409 | 409 |

Three named defect rows make the blind spots visible rather than hidden:
`signed-bytes-only-refuses-legitimate-resign`,
`terms-route-serves-second-wallet-same-terms`,
`terms-route-payer-replays-different-body-same-terms-payer` (plus
`signed-bytes-replays-different-terms-same-signature-bytes`). The proposed
terms+route+payer list closes the second-wallet hole; it does not bind the
request body, so the packet also carries `terms_route_payer_body`.

Other seller rows: route change is 409 request binding before identity check;
changed terms is 409 identity mismatch; asserted payer header alone fails
closed with `PAYER_NOT_VERIFIED` and `PAYER_HEADER_IGNORED`; TTL expiry,
first-use debit, invalid verification, boolean amount and missing prior terms
are graded.

### 2.3 bcn-pay audit reader (13 rows)

Side `bcn_audit` reads only the five documented path events with their exact
field names:

| Event | Fields beyond `time`, `prev`, `h`, `id` | Mapping |
| --- | --- | --- |
| `refused` | `address`, `amount`, `why`, `reason` | pre-authorization refusal, row stored without caller key, key `free` |
| `pending` | `address`, `amount`, `why`, `reason` | waits for owner; conservative hold `pending_owner`; fresh key blocked |
| `sent` | `address`, `amount`, `fee`, `tx`, `by` | `sent_unsettled`, counted, reconcile required, tx printed |
| `failed` `unknown: true` | `why`, `tx`, `unknown` | stays `sending`, counted, reconcile required |
| `failed` `unknown: false` | `why`, `tx`, `unknown` | `failed_bound`, not counted, key bound, fresh key allowed |
| `reconciled` `status: "sent"` | `why`, `status`, `tx` | `settled`, counted |
| `reconciled` `status: "failed"` | `why`, `status`, `tx` | `released_failed`, not counted, key bound, fresh key allowed |

- `time` must be UTC to the second; missing/wrong fields fail closed as
  `audit_event_malformed` with a named `AUDIT_<i>_...` issue.
- Other log events (`fetch`, `approval`) are ignored and counted.
- `refused` after a held key fails closed; `reconciled` without a sending row
  fails closed.
- `prev` and `h` must be present; `auditHashChainVerified` stays `false`
  because the chain formula was not supplied.
- `noopChecks` is echoed while `noopChecksVisibleInLog` stays `0` and
  `pollCountRecoverableFromLog` stays `false`: a check that changes nothing
  writes no event.
- Every row prints `realHeldSequence: false`. No synthetic sequence is passed
  off as a real held one; the rows encode documented event names and fields
  only. bcn-pay's records hold no payer and no post-authorization refusal is
  claimed for it.

## 3. Measured checks

Node and Python print one canonical JSON report with sorted keys:
**36/36** (23 seller, 13 bcn audit), 128,152 bytes, report sha256
`544e86ce861bbb35656e4e4e99dc9773e6cf4fa5bd8bd12d70245e7e33b85195`,
byte-identical across both runtimes. Guard 3/3 (`packet_digest`,
`packet_shape`, `runtime_parity`). Focused tests: v0.2 8/8 + v0.1 6/6 = 14/14.
A mutated expected verdict makes both legs exit 1 at 35/36 with identical
bytes, and fails guard checks `packet_digest` and `runtime_parity`.

Branch summary: 8 replay hits, 9 HTTP 409 conflicts, 3 seller input-invalid
rows, 3 seller defect rows (1 second wallet served first body, 1 different body
served under terms+payer, 1 changed terms replayed under signed bytes only),
1 legitimate retry refused under signed bytes only, 4 bcn audit malformed rows,
1 pre-authorization refusal, 2 ignored non-path events, 0 real held sequences,
0 verified hash chains, 0 recoverable poll counts, 0 automatic checks.

Reproduce:

```text
node packages/x402/replay-key-v02.mjs --packet spec/x402-replay-key-v0.2.json
python3 implementations/python/x402_replay_key_v02.py --packet spec/x402-replay-key-v0.2.json
node scripts/x402-replay-key-v02-sync.mjs
node --test test/integrations/x402-replay-key-v02.test.mjs test/integrations/x402-replay-key.test.mjs
```

Offline only. A code names a shape or identity mismatch, not truth.
`VERIFIED != SAFE`; `PASS != SAFE`.
