# x402 issue #4253 - bcn_pay two-call wallet rows and captured A/B replay

**Target:** [x402-foundation/x402#4253](https://github.com/x402-foundation/x402/issues/4253),
bytecoinBCN-community's `bcn_pay` shape and captured rows, VoiceScapee's
January rows, comment [8126570497](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8126570497)
**Date:** 2026-12-27
**Status:** addendum packets `CG-X402-BCN-SEND/1` (v0.1 frozen, v0.2 adds independent MCP fetch path and released-then-paid-as-new rows); offline row-shape grader
**Boundary:** no wallet, no node, no chain lookup, no automatic check, no
payment. Captured rows are synthetic test-network data from bytecoin, replayed
as published. No partnership or endorsement claimed. `VERIFIED != SAFE`; `PASS != SAFE`.

## What the thread added

bytecoinBCN-community published the real `bcn_pay` row shape at commit
`a1a1020` and two captured test-network rows (walletd 3.5.1, own test build):

- **A** (`pa_671413db80d2`): broadcast went out, answer lost to a closed
  connection. Row held with hash, fee and `sent_at` pre-recorded; same key and
  other key same invoice returned the same row; amount + fee stayed counted;
  first status ask found it and returned `sent`.
- **B** (`pa_c629435a15ef`): broadcast never reached the wallet. Code `-5`
  (`Transaction does not exist...`) at about 0 seconds and 1,790 seconds held;
  at 1,802 seconds it released. The first run released at exactly 1,800
  seconds; bytecoin named that as the script's mistake and moved the check to
  1,790. 1,800 is the inclusive release boundary.
- **Six differences from our v0.1 packet** (all kept as named divergences,
  not folded in):
  1. two-call wallet: `create_transaction` builds, `send_transaction`
     broadcasts; pre-record is before the broadcast request;
  2. a no-answer build with no hash fails at once; only broadcast no-answer
     with a hash holds;
  3. wait is from `sent_at`, not from the answer or the first ask;
  4. release path reads error text (code `-5` plus `does not exist`), stricter
     than `textIgnored: true` and dependent on wallet wording;
  5. no-hash sending row older than 600 seconds from approval (or creation)
     becomes failed without a wallet call; younger rows are skipped;
  6. same key and other key for same invoice return the existing row and send
     nothing; `repeat_invoice` is caller-set on plain pay with owner limits
     still applying; x402 fetch never sets it; a different request with
     transaction-proof is a separate purchase; the owner reconcile command is
     the third qualifying trigger.

## What CoreGuard added

`CG-X402-BCN-SEND/1` is additive; `CG-X402-WALLET-SEND/1` v0.1 stays frozen.

- Packet: `spec/x402-bcn-pay-send-v0.1.json` (28 vectors, frozen expected
  results, sha256 `04bfa4095cca7cb7fe7f5de38317e85dfe4ef1010054a2d837049494d3c8a0dd`).
- Captured rows: `spec/x402-bcn-pay-send-captured-rows.json` (A and B inputs,
  9 published limits, 4 withheld-field notes).
- Evaluator: `packages/x402/bcn-pay-send.mjs` (`evaluateBcnPay`,
  `replayCapturedBcnRows`).
- Generator: `scripts/build-x402-bcn-pay-send-packet.mjs`.
- Tests: `test/integrations/x402-bcn-pay-send.test.mjs`.
- Pointer: `spec/x402-bcn-pay-send-v0.1.md`.

### January rows, as graded rows

| Row | Result in `CG-X402-BCN-SEND/1` |
|---|---|
| build-no-answer-fails | `failed_build_no_answer`; no hash, nothing could have been broadcast, amount stops counting. |
| broadcast-no-answer-holds | `held_sending` with pre-recorded hash and `sent_at`; amount stays counted. |
| hash-recorded-before-broadcast | Pre-record at or before `sent_at` and before the broadcast request holds; pre-record after the broadcast request is `pre_record_violation`. |
| release-code-plus-text-printed | Release needs code `-5` and `does not exist` text for the exact hash after the wait. Code `-5` with `"success"` holds, other code holds, text without code holds. Send path ignores text and fails on code presence alone. Every row prints `textPolicy`. |
| no-hash-age-out-600 | 599 seconds after approval holds; 600 seconds fails without a wallet call (`failed_interrupted_before_build`). Age runs from `approvalAt`, else `createdAt`. |
| wait-from-sent-at | `at - sentAt >= 1800` releases. 1,799 is `release_pending_next_check` with `earliestReleaseCheckAt` printed; 1,800 and 1,802 release. `waitBase: "sent_at"`. |
| captured-held-row-both-outcomes | A replays to `reconciled_sent`; B replays to `released_after_negative_answer_and_wait` with status steps at 0 and 1,790 held and 1,802 released. |
| boundary-1800-inclusive | `boundaryInclusive: true`; captured first run at exactly 1,800 agrees with the inclusive rule. |
| negative-before-wait-holds | Clear code `-5` + `does not exist` at 0 and 1,790 seconds holds; does not release early. |
| same-and-other-key-same-row | While held, same key and other key same invoice return the same row, send nothing; fetch returns `payment_unconfirmed`; proposals printed separately; `repeat_invoice` caller-set rules graded. |
| released-row-keeps-hash-key-never-resends | After release: `rowKeepsHashAfterRelease: true`, `rowKeepsKeyAfterRelease: true`, `sentAtClearedAfterRelease: true`, `sentAt: null`, amount not counted, `sameKeyResendAllowed: false`; same key returns the same failed row. |
| trigger-printed-automatic-never-releases | Triggers `status_ask`, `refetch`, `reconcile`; `automatic` printed and never releases; pay-again does not run the check (`checkRunOnPayAgain: false`). |
| trust-scope-on-every-row | Every result, including invalid ones, prints `trustScope` with `releaseAuthority: "buyer_wallet"`, no chain check, no second node, restored wallet could falsely deny, cold check only once a txid exists, consensus spent permanently. |
| limits-printed-beside-row | `replayCapturedBcnRows` returns the 9 published limits and 4 withheld-field notes beside rows A and B. |

## Measured result

Focused suite: 9/9 pass. Packet report: 28/28 vectors, 72,441 bytes, sha256
`362de83b34f344b10da58ebb6d4a34cacdb8017156bad447f2dc3e69d2831942`.
Captured A: `reconciled_sent`, amount counted, caller views `same_row_returned_no_send`
and `same_row_returned_with_note_no_send`, final `sent`.
Captured B: status steps `release_pending_next_check` at 0 and 1,790, then
`released_after_negative_answer_and_wait` at 1,802; final row failed, hash and
key kept, `sent_at` cleared, amount stopped, same key returns the same failed
row with nothing sent.

## Reproduce

    node packages/x402/bcn-pay-send.mjs --packet spec/x402-bcn-pay-send-v0.1.json
    node packages/x402/bcn-pay-send.mjs --captured spec/x402-bcn-pay-send-captured-rows.json
    node --test test/integrations/x402-bcn-pay-send.test.mjs

Offline only: no wallet, node, chain lookup, keys or funds. `VERIFIED != SAFE`.

## Addendum v0.2: the two missing independent rows

VoiceScapee's [comment 8126570497](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8126570497) named the last two rows of the set: the fetch path `payment_unconfirmed` and released-then-paid-again-as-new. Both were listed as not-run-live limits; v0.2 adds them as independent offline rows beside the frozen v0.1 packet, without claiming either path ran live.

- **`mcp-fetch-path-payment-unconfirmed`.** Held `sending` row, broadcast no-answer, then MCP `bcn_fetch` path event (`mcp_fetch_path`) at 30 seconds. The row still calls `reconcile` (deciding trigger `refetch`), stays `held_sending`, returns caller view `payment_unconfirmed`, keeps the amount counted, keeps hash and `sent_at`, and never starts a second payment (`newPaymentAllowed: false`). Step reason: `mcp_fetch_path_returns_payment_unconfirmed_no_send`.
- **`released-then-paid-as-new`.** The row releases at 1,800 seconds inclusive after code `-5` plus `does not exist`; the same key returns the same failed row and sends nothing. The old row keeps hash and key, clears `sent_at`, and stops counting; `newPaymentAllowed: true` and `proposedPayment.kind: "new_key_new_payment"` allows the new key/new payment as a separate payment (`allowed: true`, `sameRow: false`). `new_key_new_payment` is blocked while the row is held (`new_key_new_payment_blocked_while_held`).

v0.2 packet: `spec/x402-bcn-pay-send-v0.2.json` (30 vectors, 140,215 bytes, sha256 `d7b6fdbbab5a45a64ec8c667d2680e2b2c6e11d13fe8b6916dd745015180a8a8`); canonical report 78,000 bytes, sha256 `58825cde92259bb8babd05abf1191f86abb325ef0997e1c8dc90478244d89e8e`, 30/30. v0.1 stays frozen: 28/28, 72,441 bytes, sha256 `362de83b34f344b10da58ebb6d4a34cacdb8017156bad447f2dc3e69d2831942`. Pointer: `spec/x402-bcn-pay-send-v0.2.md`. Tests: `test/integrations/x402-bcn-pay-send-v02.test.mjs` plus the unchanged v0.1 test file.

Reproduce:

    node packages/x402/bcn-pay-send.mjs --packet spec/x402-bcn-pay-send-v0.2.json
    node scripts/build-x402-bcn-pay-send-v02-packet.mjs
    node --test test/integrations/x402-bcn-pay-send-v02.test.mjs test/integrations/x402-bcn-pay-send.test.mjs
