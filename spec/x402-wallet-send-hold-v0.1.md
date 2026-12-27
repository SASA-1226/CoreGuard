# x402 buyer-wallet send hold and release gate - v0.1 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-wallet-send-hold-v0.1` - **Spec id:** `CG-X402-WALLET-SEND/1`
**Frozen bytes:** [`x402-wallet-send-hold-v0.1.json`](x402-wallet-send-hold-v0.1.json) - 83,731 bytes
**Digest:** `aa5a38e1011fde4563f0b9d88ac814c6173921a8f3eff469b662906499fd9064`

This is the first cut of the buyer-wallet side of x402 issue #4253, from the
Bytecoin `bcn-pay` data point in comment
[8103348447](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8103348447)
and the grader rows named by VoiceScapee in comment
[8105608719](https://github.com/x402-foundation/x402/issues/4253#issuecomment-8105608719).
There the interrupted call is the buyer's own wallet, not `/settle`: the wallet
is asked to broadcast and does not answer. The packet grades a pre-recorded
payment row plus caller-supplied wallet events. It is additive: the v0.1/v0.2/
v0.3 resign-evidence packets and the outcome/two-authorities packets are
untouched.

## Files

- Packet: `spec/x402-wallet-send-hold-v0.1.json` - 83,731 bytes, sha256
  `aa5a38e1011fde4563f0b9d88ac814c6173921a8f3eff469b662906499fd9064`.
- Node leg: `packages/x402/wallet-send-hold.mjs`.
- Python leg: `implementations/python/x402_wallet_send_hold.py` (stdlib only).
- Sync guard: `scripts/x402-wallet-send-hold-sync.mjs`.
- Tests: `test/integrations/x402-wallet-send-hold.test.mjs`.
- Report: `docs/x402-ISSUE-4253-WALLET-SEND-HOLD-2026-12-27.md`.

## Decision rows

| Row | Verdict | Reservation | New payment allowed | Cause / reason |
|---|---|---|---|---|
| Wallet error code answered to the send | `released_on_error_code` | released | yes | row failed at once; error text ignored |
| Negative answer about exact hash, trigger `status_ask` or `refetch`, wait elapsed (`at - attemptAt >= minReleaseWaitSeconds`) | `released_after_negative_answer_and_wait` | released | yes | wait and trigger printed |
| Negative answer about exact hash before wait elapsed | `release_pending_next_check` | held | no | `release_wait_not_elapsed`; earliest check time printed |
| No answer / no event yet | `held_sending` | held | no | `wallet_no_answer_unknown` / `awaiting_wallet_answer` |
| Wallet says `sent` | `held_sending` | held | no | `wallet_says_sent` |
| Wallet answer unclear | `held_sending` | held | no | `wallet_answer_unclear` |
| Error text with no error code | `held_sending` | held | no | `error_text_without_code_not_failure` |
| Negative answer for another transaction hash | `held_sending` | held | no | `release_wrong_transaction` |
| Negative answer with no trigger or an automatic/unrecognized trigger | `held_sending` | held | no | `check_trigger_missing` / `check_trigger_unrecognized` |
| Missing pre-record, malformed pre-record timestamp, or pre-record after the wallet ask | `pre_record_violation` | held | no | `pre_record_missing` / `pre_record_malformed` / `pre_record_after_wallet_ask` |
| Missing or malformed `minReleaseWaitSeconds` | `policy_malformed` | none | no | no silent default |
| Malformed attempt or proposal | `input_invalid` | none | no | named issues |
| Malformed wallet event, `error_code` without a non-empty `errorCode`, event before attempt | `event_malformed` | none | no | named issues |

Unknown is decided by absence of a structured error code, never by error
text. Release needs a negative answer ("does not exist") about the exact
pre-recorded transaction hash plus the policy wait, never silence.

## Printed facts on every row

- `check: { triggers: ["status_ask","refetch"], automatic: false, decidingTrigger, decidingCheckAt }`
- `trustScope: { releaseAuthority: "buyer_wallet", chainCheck: false, secondNodeCheck: false, restoredWalletCouldFalselyDenySentTransaction: true }`
- `amountCountedInRollingLimit`: true while held, false when released or invalid.
- `decidingEvent: { kind, at, trigger, errorCode, transactionHash }` (text is never printed or read).
- `textIgnored: true`, `earliestReleaseCheckAt`, `waitElapsedSeconds`, `issues`.

## Proposed payment rules

| Proposal kind | While held | After release |
|---|---|---|
| `same_offer_same_key` | refused: `same_key_returns_same_row` | allowed |
| `same_invoice_other_key_x402` | refused: `x402_fetch_never_repays_same_invoice` | allowed |
| `same_invoice_explicit_owner_repay` | allowed: `explicit_owner_repay_same_invoice_allowed` (narrow override; standard hold stays) | allowed |
| `new_offer_same_resource_x402` | refused: `x402_resource_hold_while_unconfirmed` | allowed |
| `new_offer_different_resource` | allowed: `outside_hold_scope_different_resource` (rolling-limit spend not evaluated) | allowed |

Top-level `newPaymentAllowed` is true only for a released reservation. The
explicit owner-tool repay override is reported in `proposedPayment.allowed`
while `reservationStatus` stays `held`.

## Vectors (28)

1. `no-answer-holds-unknown`
2. `wallet-says-sent-holds`
3. `wallet-answer-unclear-holds`
4. `error-code-releases-immediately`
5. `error-text-without-code-is-unknown`
6. `error-code-empty-is-event-malformed`
7. `no-events-awaiting-wallet`
8. `negative-answer-one-second-before-wait-holds`
9. `negative-answer-at-wait-releases-status-ask`
10. `negative-answer-after-wait-releases-refetch`
11. `negative-answer-wrong-hash-holds`
12. `negative-answer-automatic-trigger-not-release`
13. `negative-answer-missing-trigger-holds`
14. `early-negative-then-later-negative-releases`
15. `sent-after-early-negative-holds`
16. `early-negative-then-error-code-releases`
17. `pre-record-missing-holds-before-negative-answer`
18. `pre-record-after-wallet-ask-holds`
19. `policy-missing-is-malformed`
20. `attempt-hash-malformed-is-input-invalid`
21. `event-before-attempt-is-event-malformed`
22. `same-offer-same-key-blocked`
23. `same-invoice-other-key-x402-blocked`
24. `same-invoice-explicit-owner-repay-allowed`
25. `new-offer-same-resource-x402-blocked`
26. `new-offer-different-resource-allowed`
27. `released-then-new-offer-same-resource-allowed`
28. `wrong-then-right-negative-answer-releases`

## Checks run

Both legs run the frozen 28-vector packet and print one canonical JSON line
with sorted keys: 28/28, 38,020 bytes, report sha256
`46ef38605aff5c33d4d3cdf1af83257f3728a9c31d26acd21aa88e59df901a52`. Node and
Python output are byte-identical. The sync guard checks packet digest, packet
shape and runtime parity (3/3). The tests pin the summary rows (released 7,
held 17, invalid 4; 8 negative-answer checks, 7 printed triggers, 0 automatic
checks), the inclusive 1799/1800 second boundary, error-code-vs-text
discrimination, the negative controls and input immutability.

## Boundary

Caller-supplied wallet events only. No wallet, signer, node, chain lookup,
scheduler, ledger, rolling-limit enforcement or payment is performed. Release
trusts the buyer's own wallet; a restored old wallet could deny a transaction
that did go out. The check is not automatic: it runs on a status ask or a
same-resource refetch. `VERIFIED != SAFE`; `PASS != SAFE`.
