# x402 authorization-state rows - v0.2 (frozen correction)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-auth-state-v0.2` - **Spec id:** `CG-X402-AUTH-STATE/1`
**Supersedes:** `x402-auth-state-v0.1` (kept frozen in the tree)
**Frozen bytes:** [`x402-auth-state-v0.2.json`](x402-auth-state-v0.2.json) - 77,496 bytes
**Digest:** `6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17`

Correction to v0.1. v0.1 let a readable read with no events earn 402 and
`freshAttemptAllowed: true` after 60 seconds of chain time from
`evidenceSinceChainTime` alone. That let bare absence act like proven coverage.
v0.2 keeps bare readable absence a hold at any elapsed time. It earns 402 only
when coverage with a read position is proven, or when a readable
`AuthorizationCanceled` event itself crosses 60 seconds of chain time.

## Rules

1. **Event decides, bit does not.** `authorizationState: true` is never
   payment evidence; `false` is never reason to sign again. A readable
   `AuthorizationUsed` event answers 200 paid even when the bit is false, and
   prints `bitContradictedByEvent: true`.
2. **Canceled inside 60 s of chain time** is `observation_pending_hold`: 409,
   `Retry-After: 2`, network and transaction named for a cold check,
   `canStillBePaid: false`, `freshAttemptAllowed: false`. Never
   `can_still_be_paid`.
3. **Canceled at 60 s or more** (inclusive) is `not_paid_earned`: 402,
   `freshAttemptAllowed: true`, `oldAuthorizationCanStillBePaid: false`,
   `notPaidBasis: "canceled_event_past_window"`. The readable cancellation
   event proves the window; no coverage proof is required for this path.
4. **Bare readable absence is never earned not-paid.** A readable read with no
   `AuthorizationUsed` or `AuthorizationCanceled` events stays a hold at any
   elapsed chain time without proven coverage: 409 with `Retry-After: 2` while
   elapsed < 60 s, 503 `observation_pending_hold_stuck` once elapsed >= 60 s,
   `freshAttemptAllowed: false`, `notPaidBasis: null`. It never answers 402 on
   elapsed time alone.
5. **Proven coverage unlocks readable absence at 60 s.** Coverage is
   caller-supplied either as `coverage: { sinceChainTime, readPosition: { node,
   at } }` or as `evidenceSinceChainTime` plus a top-level `readPosition`.
   `readPosition` requires a non-empty `node` and a UTC `at` with
   `since <= at <= decision`; malformed coverage is `invalid_evidence`
   (`invalid_coverage` / `invalid_read_position`). A `readPosition` without a
   coverage window stays unproven and holds. With proven coverage, readable
   absence at 60 s or more (inclusive) is `not_paid_earned`: 402,
   `freshAttemptAllowed: true`, `notPaidBasis: "covered_readable_absence"`,
   `coverageProven: true`, with `coverageSinceChainTime` and `readPosition`
   printed; inside 60 s it still holds at 409.
6. **Unreadable event never answers 200.** 409 with `Retry-After: 2` while
   fresh (< 60 s chain time), then 503 payment unresolved with no
   `Retry-After` once stuck.
7. **alreadyPaid and recovery.settlement are named beside the result.** Both
   present and disagreeing holds at 503 (`already_paid_vs_recovery_not_settled`).
   `recovery.settlement: "settled"` answers 200; `"landed_failed"` on the
   omitted-event path answers 402 with a new authorization and
   `notPaidBasis: "recovery_named_landed_failed"`; `pending`/`unresolved`/
   `not_found` hold 409/503.
8. **Identity consumption prints per rail.** Hedera: `consensus_txid`,
   `cancelFreesIdentity: false`, `feesChargedOnConsensus: true` — a transaction
   ID that reached consensus is spent permanently with fees charged even when
   nothing moved, so this rail has no cancel-frees-it row. EVM:
   `authorization_nonce`, `cancelFreesIdentity: true`.
9. **Chain time, not wall clock.** Every row prints `trustScope` with
   `wallClockUsed: false`, `chainCheck: false`, `secondNodeCheck: false`,
   `authorizationBitIsPaymentEvidence: false`, `eventDecides: true`,
   `canStillBePaidIsNeverEmitted: true`,
   `coverageRequiredForReadableAbsence: true`,
   `bareReadableAbsenceNeverEarns402: true` and
   `coverageSource: "caller_supplied_coverage_and_read_position"`.
10. **Used and canceled events both present** conflicts and holds at 503.
11. **alreadyPaid true with no contradicting recovery or event** answers 200
    `already_paid_before_signing`; no new signing.

## Vectors (19)

1. `authorization-bit-never-paid`
2. `authorization-bit-true-read-absent-without-coverage-holds-at-60s`
3. `authorization-bit-false-event-used-paid`
4. `canceled-observation-pending-hold-at-59s`
5. `canceled-not-paid-earned-at-60s`
6. `readable-absence-with-coverage-earns-402`
7. `readable-absence-with-evidence-since-and-read-position-earns-402`
8. `readable-absence-with-coverage-inside-window-holds`
9. `readable-absence-with-read-position-without-since-holds`
10. `readable-absence-with-missing-read-position-invalid`
11. `readable-absence-with-read-position-before-window-invalid`
12. `readable-absence-with-coverage-missing-since-invalid`
13. `unreadable-event-holds-409-then-503-in-window`
14. `unreadable-event-holds-503-when-stuck`
15. `already-paid-before-signing`
16. `recovery-names-settlement`
17. `already-paid-vs-recovery-conflict-holds`
18. `hedera-rail-identity-consumed-at-consensus`
19. `used-and-canceled-events-conflict-holds`

## Measured result

19 vectors, 19/19 pass. Canonical report (CLI stdout, trailing newline included):
45,754 bytes, sha256
`3d79533e691a5da50f31e61039c7bddc9c8238232f94f66804baa631845c9aaa`.
By status: 200 = 3, 402 = 3, 409 = 6, 503 = 4, invalid (null) = 3. By verdict:
`observation_pending_hold` = 6, `paid` = 3, `not_paid_earned` = 3,
`invalid_evidence` = 3, `unreadable_hold` = 2, `event_conflict_hold` = 2.
`neverEmitsCanStillBePaid: true`; `authorizationBitNeverPaymentEvidence: true`.
The three 402 rows are: cancellation at 60 s, readable absence with
self-contained coverage, and readable absence with `evidenceSinceChainTime` plus
top-level `readPosition`. Bare readable absence at 60 s is a 503 hold with
`freshAttemptAllowed: false`.

## Files

- Packet: `spec/x402-auth-state-v0.2.json`
- This file: `spec/x402-auth-state-v0.2.md`
- Module: `packages/x402/auth-state-v02.mjs`
- Packet builder: `scripts/build-x402-auth-state-v02-packet.mjs`
- Tests: `test/integrations/x402-auth-state-v02.test.mjs`
- Prior frozen packet: `spec/x402-auth-state-v0.1.json` (12 vectors, untouched)

## Boundary

Caller-supplied chain events, server state, coverage proof, read position and
recovery settlement only. No network, no wallet, no signer, no RPC, no
mirror-node call, no settlement and no wall clock. Chain time is the
caller-supplied chain timestamp. A result message is never evidence. Coverage
and read position remain caller claims, not chain checks. `VERIFIED != SAFE`;
`PASS != SAFE`.
