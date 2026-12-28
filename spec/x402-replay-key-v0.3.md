# x402 replay key, pending mapping and audit hash chain - v0.3 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-28
**Packet id:** `x402-replay-key-v0.3` - **Spec id:** `CG-X402-REPLAY-KEY/3`
**Frozen bytes:** [`x402-replay-key-v0.3.json`](x402-replay-key-v0.3.json) - 533,395 bytes
**Digest:** `0a3f90516823dd351f4c72dbae63b10434627b265c975ff56465a6336d329c4c`

Corrective additive cut after bytecoinBCN-community's comment
[8160821419](https://github.com/x402-foundation/x402/issues/4198#issuecomment-8160821419)
on x402 issue #4198, checked against the published `bcnpay.py` at
[1892901](https://github.com/bytecoinBCN-community/bcn-pay/blob/1892901/bcnpay.py),
plus the earlier comments in the same thread.

v0.1 (`x402-replay-key-v0.1.json`, `CG-X402-REPLAY-KEY/1`) stays frozen and
untouched at 105,181 bytes, sha256
`80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651`.
v0.2 (`x402-replay-key-v0.2.json`, `CG-X402-REPLAY-KEY/2`) stays frozen and
untouched at 219,412 bytes, sha256
`983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e`.
Its 23 seller fingerprint rows are carried forward unchanged in meaning; its
bcn-pay pending mapping is corrected here and its hash-chain fields are now
checked with the published formula.

## 1. Pending mapping correction

A pending row **stores the caller key**. Only refused rows are stored without
it; every other payment row stores it. The rule map:

| Row state | Caller key | Invoice rule visible | Same key | Fresh key, same invoice | Fresh key, no Payment ID / `repeat_invoice` |
| --- | --- | --- | --- | --- | --- |
| `refused` | not stored | no | ordinary rules; new payment allowed | not blocked by the refused row | ordinary rules |
| `pending` | stored, bound | yes | same row (same id, status pending); no send, no new row, no new audit event | same row via invoice rule; no send | ordinary rules; usually another pending row, subject to owner cap |
| `sending` / `sent` | stored, bound | yes | same row; no send | same row via invoice rule; no send | ordinary rules |
| `failed` / `released_failed` / `rejected` / `expired` | stored, bound | no | same old row; no send | ordinary rules; new pending row allowed | ordinary rules |

Details pinned by rows:

- The invoice rule needs the same address **and** a non-empty Payment ID, and
  is skipped on `repeat_invoice`. It queries only `pending`, `sending` and
  `sent` rows. So a fresh key is blocked only by the same invoice, not by the
  key.
- The owner's `max_pending` counts waiting rows. A new payment above the cap is
  refused and stored without the caller key; the existing pending row is
  unchanged.
- After a row is rejected or marked expired, the key stays bound to it. A fresh
  key for the same invoice is no longer blocked by the invoice rule.
- Pending is marked expired lazily at the next `status`, `list`, `approve` or
  `fetch` call after the approval window (or earlier for an x402 purchase when
  the seller's offer runs out first). Until that call it is still pending for
  the invoice rule. A `pay` or `reject` call does not run that expiry.
- Only the owner approves or rejects, from the CLI. MCP cannot approve or
  reject (`ownerCliOnly: true`, `mcpCanApproveOrReject: false`).
- Amounts in audit records are strings; numeric amounts are malformed. A
  pending/refused `reason` may be an empty string because the published code
  writes `reason=""` by default; the field must be present and a string.

## 2. Published audit hash chain

From `_audit_hash`, `Store.audit` and `verify_audit` in `bcnpay.py` at
`1892901`:

```text
body = {k: v for k, v in rec.items() if k != "h"}
h = sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode()).hexdigest()
```

- `prev` is the previous line's `h`; the first line uses 64 zeros.
- The stored line has Python default spacing and insertion key order and is
  **not** what is hashed; the parsed record without `h` is.
- A line that is not JSON, or a JSON line without `h`, contributes
  `sha256(raw line without trailing newline)` as the next line's `prev`.
- `verify_audit` checks each line's `prev` equals the previous head and the
  recomputed `h` equals the stored `h`. A non-JSON line is also reported as
  `line N: not JSON`.
- This is Python's JSON serialization, not strict RFC 8785. Non-ASCII is
  written raw (`ensure_ascii=False`); amounts in records are strings.
- The chain alone proves only that lines in one file follow each other
  unchanged; it does not prove the file is complete or was not rewritten as a
  whole. The optional `anchor` CLI timestamps the current head through a BCN
  notary; an anchor fixes history up to that head only. Lines after the last
  anchor and an unanchored file are not covered.
- Because no real log lines or anchors are published, `auditHashChainVerified`
  and `realHeldSequence` remain `false` on every bcn-pay row in this packet.
  The local synthetic chain result is printed separately as `chainIntact`,
  `chainHead`, `chainProblems` and `syntheticChainIntact`.

## Vectors (63)

Seller fingerprint rows (23, carried from v0.2): the exact #4930 preimage and
the four identity-mode blind spots, route/terms conflicts, TTL, first use,
payer verification and malformed inputs.

bcn-pay audit rows (30): the pending mapping matrix above, including refused
without key, key stored on pending, same key no send/no row/no audit, same
invoice via invoice rule across pending/sending/sent, fresh key without
Payment ID and with `repeat_invoice`, waiting cap, rejected/expired bound key
and fresh-key unblock, lazy expiry and x402 offer lapse, owner CLI vs MCP
approve/reject, malformed records, empty string reason, no-op checks and
ignored other events.

Synthetic hash-chain rows (10): valid two-line genesis with spaced/unsorted
stored lines, edited content, removed line, legacy no-`h` line raw hash,
non-JSON line raw hash, non-ASCII raw serialization, amount string changed to
number, anchor covers prefix only, no anchor, anchor mismatch.

## Files and checks

- Packet: `spec/x402-replay-key-v0.3.json` - 533,395 bytes, sha256
  `0a3f90516823dd351f4c72dbae63b10434627b265c975ff56465a6336d329c4c`.
- Node leg: `packages/x402/replay-key-v03.mjs`.
- Python leg: `implementations/python/x402_replay_key_v03.py` (stdlib only).
- Builder: `scripts/build-x402-replay-key-v03-packet.mjs`.
- Sync guard: `scripts/x402-replay-key-v03-sync.mjs`.
- Tests: `test/integrations/x402-replay-key-v03.test.mjs` (7).
- Report: `docs/x402-ISSUE-4198-BCN-AUDIT-CORRECTION-2026-12-28.md`.

Both legs print one canonical JSON report (sorted keys): **63/63** (23 seller,
30 bcn audit, 10 chain), 347,442 bytes, report sha256
`8da06d9debb7358990b36602d8d0576fff9c69874b9034657cedf72cbbe7234b`,
byte-identical across Node and Python. Guard 3/3 (`packet_digest`,
`packet_shape`, `runtime_parity`). Focused tests: v0.3 7/7; frozen v0.2 8/8
and v0.1 6/6 stay green.

Reproduce:

```text
node packages/x402/replay-key-v03.mjs --packet spec/x402-replay-key-v0.3.json
python3 implementations/python/x402_replay_key_v03.py --packet spec/x402-replay-key-v0.3.json
node scripts/x402-replay-key-v03-sync.mjs
node --test test/integrations/x402-replay-key-v03.test.mjs test/integrations/x402-replay-key-v02.test.mjs test/integrations/x402-replay-key.test.mjs
```

Offline only: no SQLite database, wallet, HTTP server, replay cache, node,
chain or notary call, payment or debit. The pending combinations were read
from published code, not run live. `VERIFIED != SAFE`; `PASS != SAFE`.
