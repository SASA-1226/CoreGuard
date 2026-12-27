# x402 authorization-state rows - v0.1 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-auth-state-v0.1` - **Spec id:** `CG-X402-AUTH-STATE/1`
**Frozen bytes:** [`x402-auth-state-v0.1.json`](x402-auth-state-v0.1.json) - 42,089 bytes
**Digest:** `cda7d4af971725b8120d16e9757232e128c4ad299e19a81d0696f38dd9ebf909`

Reference rows for the seller-side cancellation catch named in x402 issue #4293
comment 8120177403. They grade the rule from VoiceScapee's paragraph; they are
not a replay of her captured payloads. When captured rows are published, they
go beside these vectors and disagreements are printed, not edited away.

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
   `freshAttemptAllowed: true`, `oldAuthorizationCanStillBePaid: false`.
4. **Unreadable event never answers 200.** 409 with `Retry-After: 2` while
   fresh (< 60 s chain time), then 503 payment unresolved with no
   `Retry-After` once stuck.
5. **alreadyPaid and recovery.settlement are named beside the result.** Both
   present and disagreeing holds at 503 (`already_paid_vs_recovery_not_settled`).
   `recovery.settlement: "settled"` answers 200; `"landed_failed"` answers 402
   with a new authorization; `pending`/`unresolved`/`not_found` hold 409/503.
6. **Identity consumption prints per rail.** Hedera: `consensus_txid`,
   `cancelFreesIdentity: false`, `feesChargedOnConsensus: true` — a transaction
   ID that reached consensus is spent permanently with fees charged even when
   nothing moved, so this rail has no cancel-frees-it row. EVM:
   `authorization_nonce`, `cancelFreesIdentity: true`.
7. **Chain time, not wall clock.** Every row prints `trustScope` with
   `wallClockUsed: false`, `chainCheck: false`, `secondNodeCheck: false`,
   `authorizationBitIsPaymentEvidence: false`, `eventDecides: true` and
   `canStillBePaidIsNeverEmitted: true`.
8. **Used and canceled events both present** conflicts and holds at 503.
9. **alreadyPaid true with no contradicting recovery or event** answers 200
   `already_paid_before_signing`; no new signing.

## Vectors (12)

1. `authorization-bit-never-paid`
2. `authorization-bit-true-read-absent-invalid-ready`
3. `authorization-bit-false-event-used-paid`
4. `canceled-observation-pending-hold-at-59s`
5. `canceled-not-paid-earned-at-60s`
6. `unreadable-event-holds-409-then-503-in-window`
7. `unreadable-event-holds-503-when-stuck`
8. `already-paid-before-signing`
9. `recovery-names-settlement`
10. `already-paid-vs-recovery-conflict-holds`
11. `hedera-rail-identity-consumed-at-consensus`
12. `used-and-canceled-events-conflict-holds`

## Measured result

12 vectors, 12/12 pass. Canonical report (CLI stdout, trailing newline included):
24,025 bytes, sha256
`7dc8aa16f6cf95fc473781364556fb626df052ae09e3d11dd9c74d9691b207af`.
By status: 200 = 3, 402 = 2, 409 = 4, 503 = 3. By verdict:
`observation_pending_hold` = 3, `not_paid_earned` = 2, `paid` = 3,
`unreadable_hold` = 2, `event_conflict_hold` = 2.
`neverEmitsCanStillBePaid: true`; `authorizationBitNeverPaymentEvidence: true`.

## Files

- Packet: `spec/x402-auth-state-v0.1.json`
- This file: `spec/x402-auth-state-v0.1.md`
- Module: `packages/x402/auth-state.mjs`
- Packet builder: `scripts/build-x402-auth-state-packet.mjs`
- Tests: `test/integrations/x402-auth-state.test.mjs` (7 tests)

## Boundary

Caller-supplied chain events, server state and recovery settlement only. No
network, no wallet, no signer, no RPC, no mirror-node call, no settlement and
no wall clock. Chain time is the caller-supplied chain timestamp. A result
message is never evidence. `VERIFIED != SAFE`; `PASS != SAFE`.
