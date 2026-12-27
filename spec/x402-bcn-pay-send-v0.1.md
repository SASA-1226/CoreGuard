# CG-X402-BCN-SEND/1 - bcn_pay two-call wallet rows (v0.1)

Addendum to `CG-X402-WALLET-SEND/1` (v0.1), cut from the Bytecoin
`bcn_pay` comment in x402 issue #4253 and the two captured test-network rows
A/B posted on 2026-12-27. Offline row-shape grader only; no wallet, node, chain
lookup, automatic check or payment.

## Files

- Packet: `spec/x402-bcn-pay-send-v0.1.json` (28 vectors, frozen expected results).
- Captured rows: `spec/x402-bcn-pay-send-captured-rows.json` (A and B inputs plus
  the published limits and withheld fields).
- Evaluator: `packages/x402/bcn-pay-send.mjs` (`evaluateBcnPay`, `replayCapturedBcnRows`).
- Generator: `scripts/build-x402-bcn-pay-send-packet.mjs`.
- Tests: `test/integrations/x402-bcn-pay-send.test.mjs`.

## Rules implemented

| Rule | Behavior |
|---|---|
| Phase split | No answer on the build call with no hash fails at once (`failed_build_no_answer`); no answer on the broadcast call with a pre-recorded hash holds (`held_sending`). |
| Pre-record | Hash, fee and `sent_at` must be written before the broadcast request. `preRecordedAt` after `sentAt`, or broadcast requested earlier than the pre-record, is `pre_record_violation`. |
| Wait | Counted from `sent_at`; `at - sentAt >= minReleaseWaitSeconds` releases, so 1800 is inclusive and 1799 stays `release_pending_next_check` with `earliestReleaseCheckAt` printed. |
| Release path | Requires the negative answer's code `-5` AND text containing `does not exist`, for the exact recorded hash, on a qualifying trigger. Code with other text, other code, or text without code holds. The send path ignores text and fails on code presence alone. These are printed on every row as `textPolicy`. |
| No-hash age-out | A `sending` row with no hash fails without a wallet call at 600 seconds from `approvalAt` (or `createdAt` when no approval). Younger rows are skipped. |
| Triggers | `status_ask`, `refetch`, `reconcile`; none automatic. Paying again returns the same row and does not run the check. |
| Same row / override | While held, same key and another key for the same invoice return the existing row and send nothing; x402 fetch returns `payment_unconfirmed`; a different request with transaction-proof is a separate purchase; `repeat_invoice` is caller-set on plain pay, same key still wins, and owner limits still apply. |
| Terminal row | After release the row keeps its hash and key, clears `sent_at`, stops counting the amount, and the same key never resends. |
| Trust scope | Printed on every row, including invalid ones. Release authority is the buyer wallet; no chain or second-node check; a restored wallet could falsely deny a sent transaction. |

## Captured rows

Row A (`pa_671413db80d2`): broadcast went out, answer lost; held, same key and
other key return the same row, amount and fee stay counted; first status ask
finds the transaction and returns `reconciled_sent`.

Row B (`pa_c629435a15ef`): broadcast never reached the wallet; code `-5` with
`does not exist` at about 0 seconds and 1,790 seconds holds; at 1,802 seconds
releases. The first run at exactly 1,800 seconds released, and bytecoin named
that as the script's expectation mistake: 1,800 is inclusive. After release the
row keeps hash and key, clears `sent_at`, stops counting, and the same key
returns the same failed row with nothing sent.

Limits and withheld fields from the capture are carried beside the replay
result (`limits`, `withheld`), not summarized away.

## Reproduce

    node packages/x402/bcn-pay-send.mjs --packet spec/x402-bcn-pay-send-v0.1.json
    node packages/x402/bcn-pay-send.mjs --captured spec/x402-bcn-pay-send-captured-rows.json
    node --test test/integrations/x402-bcn-pay-send.test.mjs

Offline only. `VERIFIED != SAFE`; `PASS != SAFE`.
