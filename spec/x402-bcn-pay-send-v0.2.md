# CG-X402-BCN-SEND/1 - bcn_pay rows v0.2 (MCP fetch path and released-then-paid-as-new)

Addendum to `CG-X402-WALLET-SEND/1` and `x402-bcn-pay-send-v0.1`. Keeps the 28
frozen v0.1 vectors and adds two independent rows asked for after VoiceScapee's
comment 8126570497: the MCP fetch path `payment_unconfirmed` row and the
released-then-paid-as-new row. Both are offline caller-supplied row shapes, not
new live captures; the captured rows' published limits still say those two
paths were not run live.

## Files

- Packet: `spec/x402-bcn-pay-send-v0.2.json` (30 vectors, frozen expected results).
- Prior frozen packet: `spec/x402-bcn-pay-send-v0.1.json` (28 vectors, untouched).
- Captured rows: `spec/x402-bcn-pay-send-captured-rows.json` (A and B inputs plus
  the published limits and withheld fields).
- Evaluator: `packages/x402/bcn-pay-send.mjs` (`evaluateBcnPay`,
  `replayCapturedBcnRows`; adds event kind `mcp_fetch_path` and gates
  `new_key_new_payment` while held).
- Generator: `scripts/build-x402-bcn-pay-send-v02-packet.mjs`.
- Tests: `test/integrations/x402-bcn-pay-send-v02.test.mjs` (v0.2 rows) and
  `test/integrations/x402-bcn-pay-send.test.mjs` (v0.1 baseline, unchanged).

## New independent rows

| Row | Input | Result |
|---|---|---|
| `mcp-fetch-path-payment-unconfirmed` | Held `sending` row with broadcast no-answer, then MCP `bcn_fetch` path event (`mcp_fetch_path`) while still unconfirmed. | `held_sending`, caller view `payment_unconfirmed`, deciding trigger `refetch`, `newPaymentAllowed: false`, amount stays counted, no second payment, hash and `sent_at` kept. |
| `released-then-paid-as-new` | Row releases at 1,800 s inclusive after code `-5` plus `does not exist`; same key paid again, with `proposedPayment.kind: "new_key_new_payment"`. | `released_after_negative_answer_and_wait`, row `failed`, old row keeps hash and key, clears `sent_at`, stops counting, same key returns the same failed row and sends nothing; `newPaymentAllowed: true` and `proposedPayment` allows `new_key_new_payment` as a separate payment. |

The evaluator prints the MCP fetch step as
`mcp_fetch_path_returns_payment_unconfirmed_no_send` while held; after release
it returns the terminal existing row with
`row_terminal_mcp_fetch_path_existing_row_returned` and caller view `failed`.
`new_key_new_payment` is blocked while the row is held
(`new_key_new_payment_blocked_while_held`) and allowed after release.

## Rules implemented (v0.2 unchanged plus new rows)

| Rule | Behavior |
|---|---|
| Phase split | Build no answer with no hash fails at once (`failed_build_no_answer`); broadcast no answer with a pre-recorded hash holds (`held_sending`). |
| Pre-record | Hash, fee and `sent_at` must be written before the broadcast request. `preRecordedAt` after `sentAt`, or broadcast requested earlier than the pre-record, is `pre_record_violation`. |
| Wait | Counted from `sent_at`; `at - sentAt >= minReleaseWaitSeconds` releases, so 1800 is inclusive and 1799 stays `release_pending_next_check` with `earliestReleaseCheckAt` printed. |
| Release path | Requires code `-5` AND text containing `does not exist`, for the exact recorded hash, on a qualifying trigger. Code with other text, other code, or text without code holds. Send path ignores text and fails on code presence alone. |
| No-hash age-out | A `sending` row with no hash fails without a wallet call at 600 seconds from `approvalAt` (or `createdAt`). Younger rows are skipped. |
| Triggers | `status_ask`, `refetch`, `reconcile`; none automatic. Paying again returns the same row and does not run the check. MCP fetch path records the `refetch` check and never starts a second payment. |
| Same row / override | While held, same key and another key for the same invoice return the existing row and send nothing; MCP fetch path returns `payment_unconfirmed`; a different request with transaction-proof is a separate purchase; `repeat_invoice` is caller-set on plain pay, same key still wins, and owner limits still apply. |
| Released then paid as new | After release the row keeps hash and key, clears `sent_at`, stops counting, and same key never resends; a new key/new payment is allowed as a separate payment. |
| Trust scope | Printed on every row, including invalid ones. Release authority is the buyer wallet; no chain or second-node check; a restored wallet could falsely deny a sent transaction. |

## Measured result

- Packet: `spec/x402-bcn-pay-send-v0.2.json` - 140,215 bytes, sha256
  `d7b6fdbbab5a45a64ec8c667d2680e2b2c6e11d13fe8b6916dd745015180a8a8`
- Report: 30/30 vectors, 78,000 bytes, sha256
  `58825cde92259bb8babd05abf1191f86abb325ef0997e1c8dc90478244d89e8e`
- v0.1 frozen baseline stays 28/28, 72,441 bytes, sha256
  `362de83b34f344b10da58ebb6d4a34cacdb8017156bad447f2dc3e69d2831942`

## Reproduce

    node packages/x402/bcn-pay-send.mjs --packet spec/x402-bcn-pay-send-v0.2.json
    node packages/x402/bcn-pay-send.mjs --captured spec/x402-bcn-pay-send-captured-rows.json
    node scripts/build-x402-bcn-pay-send-v02-packet.mjs
    node --test test/integrations/x402-bcn-pay-send-v02.test.mjs test/integrations/x402-bcn-pay-send.test.mjs

Offline only. These rows are caller-supplied offline shapes; they do not claim
the fetch path or released-then-paid-as-new ran live. `VERIFIED != SAFE`;
`PASS != SAFE`.
