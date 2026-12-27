# x402 issue #4253 - buyer-wallet send hold and release gate (v0.1)

**Target:** [x402-foundation/x402#4253](https://github.com/x402-foundation/x402/issues/4253), data point in comment [8103348447](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8103348447), reply in comment [8105608719](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8105608719)
**Date:** 2026-12-27
**Status:** draft reference packet + dual-leg implementation; offline, caller-supplied wallet events only
**Boundary:** no wallet, no node, no chain lookup, no automatic check, no payment. No partnership or endorsement with Bytecoin/bcn-pay claimed. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What the thread added

bytecoinBCN-community described the buyer-wallet side of "may the client sign
again" from `bcn-pay` (commit a1a1020): the interrupted call is the buyer's own
wallet, not `/settle`. Their rules: write the payment row and transaction hash
before asking the wallet to send; a wallet error code fails the row at once; no
answer stays `sending` / unknown with the hash, amount counted in the rolling
24-hour limit; while sending, nothing more is paid for that offer, the same key
returns the same row, and the same address + Payment ID is blocked across keys
unless the owner's tool is explicitly told to pay the same invoice again; x402
also holds new offers for the same resource while unconfirmed; release needs
the wallet's own "does not exist" answer for that exact hash plus 30 minutes,
never silence; unknown is decided by absence of an error code, not error text.

Two limits they printed: release trusts the buyer's own wallet (no chain or
second node; a restored old wallet could deny a transaction that went out) and
the check is not automatic (it runs on status ask or same-resource refetch).
VoiceScapee pinned the grader rows in reply: unknown holds the reservation,
release needs a negative answer about that exact transaction plus a wait,
trust scope printed, check trigger printed, each graded as separate rows.

## 2. What CoreGuard added

`CG-X402-WALLET-SEND/1` is a new, additive, frozen packet and dual-leg grader
for exactly that buyer-wallet path. Existing packets (`CG-X402-RESIGN-EVIDENCE/1`
v0.1/v0.2/v0.3, `x402-settlement-outcome-v0.6`, two-authorities v0.1/v0.2) are
untouched.

Files:

- Packet: `spec/x402-wallet-send-hold-v0.1.json` - 83,731 bytes, sha256
  `aa5a38e1011fde4563f0b9d88ac814c6173921a8f3eff469b662906499fd9064`.
- Pointer doc: `spec/x402-wallet-send-hold-v0.1.md`.
- Node leg: `packages/x402/wallet-send-hold.mjs`.
- Python leg: `implementations/python/x402_wallet_send_hold.py` (stdlib only).
- Sync guard: `scripts/x402-wallet-send-hold-sync.mjs`.
- Tests: `test/integrations/x402-wallet-send-hold.test.mjs` (6).

### 2.1 The four pinned rows, as graded rows

| Pinned row | How the packet grades it | Vectors |
|---|---|---|
| unknown-holds-reservation | No answer, no event, `sent`, unclear answer, and error text without a code all stay `held_sending`, `newPaymentAllowed: false`, with `amountCountedInRollingLimit: true` and the hash printed. A structured error code (`errorCode` non-empty) releases at once; its text is ignored. | 1-7 |
| release-negative-answer-plus-wait | `released_after_negative_answer_and_wait` needs a `not_found` event for the exact pre-recorded hash, a valid trigger, and `at - attemptAt >= minReleaseWaitSeconds` (inclusive). One second short stays `release_pending_next_check` with `earliestReleaseCheckAt` printed. Wrong hash, early answer, wrong-then-right answer, early-then-later answer and sent-after-early are separate rows. | 8-16, 28 |
| release-trust-scope-printed | Every result carries `trustScope: { releaseAuthority: "buyer_wallet", chainCheck: false, secondNodeCheck: false, restoredWalletCouldFalselyDenySentTransaction: true }`. A pre-record missing, malformed, or written after the wallet ask grades `pre_record_violation` and never releases. | every row; 17-18 |
| check-trigger-printed | Only `status_ask` and `refetch` are qualifying triggers. Missing, unrecognized or `automatic` triggers never release; the trigger prints in `decidingEvent.trigger` and `check.decidingTrigger`. `check.automatic` is false on every row. `release_pending_next_check` is a distinct state from `released_after_negative_answer_and_wait`. | 8-13 |

### 2.2 Hold scope and proposals

While held, `same_offer_same_key` returns the same row, `same_invoice_other_key_x402`
is refused (x402 fetch never repays the same invoice), `new_offer_same_resource_x402`
is refused while unconfirmed, and `same_invoice_explicit_owner_repay` is the
narrow owner-tool override (allowed in `proposedPayment` while the standard
reservation stays held). `new_offer_different_resource` is outside the hold
scope; rolling-limit spend is not evaluated by this packet. After a released
state, a proposed new payment is allowed. Top-level `newPaymentAllowed` is true
only for a released reservation.

### 2.3 Evidence scope, stated

bytecoin's own evidence scope: unit tests with a stand-in wallet only; a lost
broadcast on a real wallet was not reproduced; the release-then-pay-again path
was read from the code, not tested. This packet adds offline vectors derived
from the rules in the comment; it does not run `bcn-pay`, does not drive a real
or stand-in wallet, and does not re-grade their seller-side statuses
(`503 nodes_disagree_or_unreachable`, `402 invalid_exact_transaction_proof_transaction_not_found`,
`402 settlement_pending` with transaction and Retry-After). Those remain
non-paid pending outcomes where no re-sign is licensed.

## 3. Measured result

Both legs run the frozen 28-vector packet and print one canonical JSON line
with sorted keys: **28/28**, 38,020 bytes, report sha256
`46ef38605aff5c33d4d3cdf1af83257f3728a9c31d26acd21aa88e59df901a52`. Node and
Python are byte-identical. The guard checks `packet_digest`, `packet_shape`
and `runtime_parity`: 3/3. Tests: 6/6. Summary: 28 rows - 7 released, 17 held,
4 invalid; 8 deciding negative-answer checks, 7 with a printed trigger, 0
automatic checks; 28 rows with `textIgnored: true`.

Negative controls: a mutated expected verdict fails both legs and the guard;
`error_code` with empty code or text-only error never fails the row; the
trigger `automatic` never releases; a wrong-hash negative answer prints its
hash and holds; pre-record after the ask or absent pre-record holds; inputs are
not mutated.

## 4. Reproduce

Regenerate both legs (identical canonical JSON):

    node packages/x402/wallet-send-hold.mjs --packet spec/x402-wallet-send-hold-v0.1.json
    python3 implementations/python/x402_wallet_send_hold.py --packet spec/x402-wallet-send-hold-v0.1.json

Run the guard and focused tests:

    node scripts/x402-wallet-send-hold-sync.mjs
    node --test test/integrations/x402-wallet-send-hold.test.mjs

Offline only: no wallet, node, chain lookup, keys or funds. `VERIFIED != SAFE`.
