# x402 issue #4198 - bcn-pay pending mapping and audit hash-chain correction (v0.3)

**Target:** [x402-foundation/x402#4198](https://github.com/x402-foundation/x402/issues/4198)
**Correction:** bytecoinBCN-community,
[comment 8160821419](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8160821419)
**Published code read:** [`bcnpay.py` at 1892901](https://github.com/bytecoinBCN-community/bcn-pay/blob/1892901/bcnpay.py)
**Date:** 2026-12-28
**Status:** corrective frozen packet `CG-X402-REPLAY-KEY/3`, dual-leg Node and Python, offline caller-supplied records and synthetic lines only
**Boundary:** no SQLite database, wallet, HTTP server, replay cache, node, chain or notary call, payment or debit. The published code was read, not run live. No real held sequence is claimed; no real log lines or anchors were published, so `auditHashChainVerified` and `realHeldSequence` remain false. No partnership, endorsement or adoption is claimed. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What was wrong and what the correction settled

The frozen v0.2 packet got one row wrong and left one formula uncomputed:

1. **Pending mapping.** v0.2 said a pending row holds the key conservatively and
   blocks a fresh key. The published code shows the opposite split: a pending
   row **stores the caller key**; only refused rows are stored without it.
   Same key returns the same row with no new send, row or audit event. Another
   key with the same address and non-empty Payment ID returns that row through
   the **invoice rule**, which covers `pending`, `sending` and `sent`. A fresh
   key without a Payment ID, or with `repeat_invoice`, follows ordinary rules
   and may create another pending row. A fresh key is blocked only by the same
   invoice, and the owner's `max_pending` caps waiting rows. After rejection or
   expiry the key stays bound to its row, while a fresh key for the same
   invoice is no longer blocked because the invoice rule looks only at
   pending, sending and sent. Pending expires lazily at the next status, list,
   approve or fetch call after the approval window (or earlier when an x402
   seller's offer lapses); until that call it is still pending for the invoice
   rule. Only the owner approves or rejects, from the CLI, never through MCP.
2. **Audit hash chain.** v0.2 required `prev` and `h` but did not recompute
   them. The formula is now known and implemented:

```text
body = {k: v for k, v in rec.items() if k != "h"}
h = sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode()).hexdigest()
```

`prev` is the previous line's `h`, 64 zeros on the first line. The stored line
has Python spacing and insertion key order and is not what is hashed. A
non-JSON line, or a JSON line without `h`, counts as
`sha256(raw line without trailing newline)` for the next line's `prev`. The
check requires each line's `prev` to match the line before and the recomputed
`h` to match the stored one. Amounts in records are strings; the serialization
is Python's JSON, not strict RFC 8785. A chain alone does not prove the file is
complete or was not rewritten as a whole; the optional notary anchor fixes
history only up to the last anchored head, and lines after it or an unanchored
file remain uncovered.

## 2. What CoreGuard changed

v0.2 (`spec/x402-replay-key-v0.2.json`, 219,412 bytes, sha256
`983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e`) and v0.1
stay frozen and untouched. v0.3 is additive and wraps the 23 seller rows,
replaces the bcn-pay audit rows with the corrected mapping, and adds a
synthetic audit-chain verifier.

- **Packet:** `spec/x402-replay-key-v0.3.json` - 63 vectors (23 seller, 30
  bcn-pay audit, 10 synthetic chain), 533,395 bytes, sha256
  `0a3f90516823dd351f4c72dbae63b10434627b265c975ff56465a6336d329c4c`.
- **Pointer:** `spec/x402-replay-key-v0.3.md`.
- **Node leg:** `packages/x402/replay-key-v03.mjs` (exports `auditHash`,
  `evaluateReplayKeyV03`, `runPacketV03`, `branchSummary`).
- **Python leg:** `implementations/python/x402_replay_key_v03.py` (stdlib only).
- **Builder:** `scripts/build-x402-replay-key-v03-packet.mjs`.
- **Sync guard:** `scripts/x402-replay-key-v03-sync.mjs`.
- **Tests:** `test/integrations/x402-replay-key-v03.test.mjs` (7).

### 2.1 Corrected pending mapping rows (30)

| Row group | What it pins |
| --- | --- |
| Refused | row stored without caller key, key free, same-key retry ordinary rules |
| Pending stores key | `callerKeyStored: true`, `keyBound: true`, visible to invoice rule |
| Same key pending | same row id, status pending, no send, no new row, no new audit event |
| Fresh key same invoice | invoice rule returns same pending row; covers sending and sent too |
| Fresh key no Payment ID / `repeat_invoice` | ordinary rules, new pending row allowed, fresh key not blocked by key alone |
| Owner cap | `waitingRows >= maxPending` refuses new payment with refused row stored without key; existing pending unchanged |
| Rejected / expired | key stays bound; same key returns old row; fresh key same invoice unblocked |
| Lazy expiry | no status/list/approve/fetch call yet leaves row pending for invoice rule; status call expires it; x402 offer lapse expires earlier on fetch |
| Owner decisions | owner CLI approve/reject allowed; MCP approve/reject forbidden; approve after window lazy-expires and fails |
| Shape checks | numeric amount malformed, missing reason malformed, empty reason valid, missing h/prev rejected, malformed state transitions fail closed |

Every row keeps `auditHashChainVerified: false`, `realHeldSequence: false`,
`ownerCliOnly: true`, `mcpCanApproveOrReject: false`,
`pollCountRecoverableFromLog: false`, and prints the frozen scope and boundary.

### 2.2 Audit hash-chain rows (10)

| Row | Result |
| --- | --- |
| `bcn-chain-valid-two-line-genesis` | spaced, unsorted stored lines verify; first `prev` is 64 zeros; head equals second `h` |
| `bcn-chain-edited-content-detected` | changed field without recomputing `h` -> content mismatch |
| `bcn-chain-removed-line-prev-mismatch-detected` | removed first line -> line 1 prev mismatch |
| `bcn-chain-legacy-no-h-line-hashes-raw-for-next-prev` | legacy JSON without `h` verified by raw-line sha256 for next prev |
| `bcn-chain-non-json-line-hashes-raw-and-reports-problem` | non-JSON line reports `not JSON`; next prev still equals raw-line sha256 |
| `bcn-chain-non-ascii-ensure-ascii-false` | raw Arabic/emoji/café bytes hash correctly with `ensure_ascii=False` |
| `bcn-chain-amount-string-vs-number-changed` | stored `"1200"` changed to numeric `1200` fails content hash |
| `bcn-chain-anchor-covers-prefix-only` | matching anchor covers line 1 only; line 2 uncovered; whole-file completeness false |
| `bcn-chain-no-anchor-does-not-prove-completeness` | unanchored intact chain still does not prove completeness; verified/real flags false |
| `bcn-chain-anchor-mismatch-detected` | anchor head differs from line head -> covers nothing |

## 3. Measured checks

Node and Python print one canonical JSON report with sorted keys: **63/63**,
347,442 bytes, report sha256
`8da06d9debb7358990b36602d8d0576fff9c69874b9034657cedf72cbbe7234b`,
byte-identical across both runtimes. Guard **3/3** (`packet_digest`,
`packet_shape`, `runtime_parity`). Focused tests: v0.3 **7/7**; frozen v0.2
**8/8** and v0.1 **6/6** remain green. A mutated v0.3 expected verdict makes
both legs exit 1 at 62/63 with identical bytes and fails guard checks
`packet_digest` and `runtime_parity`.

Branch summary: 8 seller replay hits, 9 seller 409 conflicts, 3 seller
input-invalid rows, 3 seller defect rows, 30 bcn audit rows (5 malformed, 1
pre-authorization refusal, 2 ignored non-path events, 3 lazy expiries, 4
invoice-rule hits, 4 same-key no-send/no-audit returns, 2 forbidden MCP
decisions), 10 chain rows (6 synthetic chains intact, 4 intentionally broken),
0 real held sequences, 0 verified real hash chains, 0 recoverable poll counts,
0 automatic checks.

Reproduce:

```text
node packages/x402/replay-key-v03.mjs --packet spec/x402-replay-key-v0.3.json
python3 implementations/python/x402_replay_key_v03.py --packet spec/x402-replay-key-v0.3.json
node scripts/x402-replay-key-v03-sync.mjs
node --test test/integrations/x402-replay-key-v03.test.mjs test/integrations/x402-replay-key-v02.test.mjs test/integrations/x402-replay-key.test.mjs
```

Offline only. A row names a shape, state transition, hash or anchor scope; it
proves no live payment, no real log and no adoption. `VERIFIED != SAFE`;
`PASS != SAFE`.

## 4. Links

- Correction comment:
  https://github.com/x402-foundation/x402/issues/4198#issuecomment-8160821419
- Published code:
  https://github.com/bytecoinBCN-community/bcn-pay/blob/1892901/bcnpay.py
- Frozen v0.3 packet: `spec/x402-replay-key-v0.3.json`
- Pointer and rows: `spec/x402-replay-key-v0.3.md`
