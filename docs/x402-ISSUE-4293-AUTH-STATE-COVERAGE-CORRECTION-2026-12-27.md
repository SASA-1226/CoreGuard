# x402 issue #4293 - auth-state correction: bare readable absence stays a hold

**Target:** [x402-foundation/x402#4293](https://github.com/x402-foundation/x402/issues/4293)
**Date:** 2026-12-27
**Status:** correction packet `x402-auth-state-v0.2`; offline, caller-supplied evidence only
**Supersedes:** the readable-absence path in `x402-auth-state-v0.1`
**Boundary:** no network, no wallet, no signer, no RPC, no mirror-node call, no
settlement, no wall clock and no production claim. Coverage and read position
are caller claims, not chain checks. `VERIFIED != SAFE`; `PASS != SAFE`.

## What was wrong in v0.1

`x402-auth-state-v0.1` had a readable read with no events earn 402 and
`freshAttemptAllowed: true` at 60 seconds of chain time from
`evidenceSinceChainTime` alone. A readable absence is not proof that the read
covered the window, so that gave bare absence the same outcome as a proven
cancellation.

The v0.1 packet stays frozen in the tree as history. v0.2 is the additive
correction; its 19 vectors replace the active auth-state row set.

## What v0.2 changes

- **Bare readable absence holds at any elapsed time.** No events and no proven
  coverage: 409 with `Retry-After: 2` while elapsed < 60 s, 503
  `observation_pending_hold_stuck` once elapsed >= 60 s; `freshAttemptAllowed`
  stays false and `notPaidBasis` stays null. At 60 s the reason is
  `authorization_bit_never_paid_without_coverage` (or
  `no_payment_event_without_coverage` when the bit is false).
- **Coverage with a read position unlocks 402 after 60 s.** Caller supplies
  `coverage: { sinceChainTime, readPosition: { node, at } }` or
  `evidenceSinceChainTime` plus a top-level `readPosition`. `readPosition`
  requires non-empty `node` and UTC `at` with `since <= at <= decision`.
  Malformed coverage/read position fails closed as `invalid_evidence`
  (`invalid_coverage` / `invalid_read_position`). A `readPosition` without a
  window stays unproven. With proven coverage and readable absence at 60 s or
  more (inclusive): 402, `freshAttemptAllowed: true`,
  `notPaidBasis: "covered_readable_absence"`, `coverageProven: true`, with
  `coverageSinceChainTime` and `readPosition` printed.
- **Readable `AuthorizationCanceled` at 60 s is unchanged.** The event itself
  proves the window: 402 with `freshAttemptAllowed: true` and
  `notPaidBasis: "canceled_event_past_window"`, no coverage required. At 59 s
  it remains `observation_pending_hold` 409 with `Retry-After: 2`.
- **No other rule moved.** Paid `AuthorizationUsed` 200, unreadable 409 then
  503, `alreadyPaid` / recovery settlement naming and 503 conflict, Hedera/EVM
  identity consumption, and used+canceled 503 conflict stay the same.

## Vectors added or corrected in v0.2

| Row | Input | Result |
|---|---|---|
| `authorization-bit-true-read-absent-without-coverage-holds-at-60s` | readable, no events, 60 s, no coverage | 503 hold, `freshAttemptAllowed: false` (v0.1 wrongly answered 402) |
| `readable-absence-with-coverage-earns-402` | readable, no events, `coverage.sinceChainTime` + `coverage.readPosition` at 60 s | 402, `notPaidBasis: "covered_readable_absence"` |
| `readable-absence-with-evidence-since-and-read-position-earns-402` | readable, no events, `evidenceSinceChainTime` + top-level `readPosition` at 60 s | 402, `notPaidBasis: "covered_readable_absence"` |
| `readable-absence-with-coverage-inside-window-holds` | readable, no events, proven coverage at 30 s | 409 hold, `freshAttemptAllowed: false` |
| `readable-absence-with-read-position-without-since-holds` | readable, no events, `readPosition` but no window | 409 hold, `coverageProven: false` |
| `readable-absence-with-missing-read-position-invalid` | `coverage` without `readPosition` | `invalid_evidence`, `invalid_read_position` |
| `readable-absence-with-read-position-before-window-invalid` | `readPosition.at` before `sinceChainTime` | `invalid_evidence`, `invalid_read_position` |
| `readable-absence-with-coverage-missing-since-invalid` | `coverage` without `sinceChainTime` | `invalid_evidence`, `invalid_coverage` |

## Measured

- Packet: `spec/x402-auth-state-v0.2.json` — 77,496 bytes, sha256
  `6aac0e01fdfddaeefdb83d5ca233a70d33730f1d68e58beb2bf7a658a8fe6d17`
- Result: 19/19 vectors. By status: 200 = 3, 402 = 3, 409 = 6, 503 = 4,
  invalid (null) = 3. By verdict: `observation_pending_hold` = 6, `paid` = 3,
  `not_paid_earned` = 3, `invalid_evidence` = 3, `unreadable_hold` = 2,
  `event_conflict_hold` = 2.
- Canonical report (CLI stdout, trailing newline included): 45,754 bytes,
  sha256 `3d79533e691a5da50f31e61039c7bddc9c8238232f94f66804baa631845c9aaa`
- `neverEmitsCanStillBePaid: true`; `authorizationBitNeverPaymentEvidence: true`
- v0.1 frozen baseline stays 12/12, 42,089 bytes, sha256
  `cda7d4af971725b8120d16e9757232e128c4ad299e19a81d0696f38dd9ebf909`; its
  bare-absence 402 row is superseded, not silently re-graded.
- Files: `spec/x402-auth-state-v0.2.md`, `packages/x402/auth-state-v02.mjs`,
  `scripts/build-x402-auth-state-v02-packet.mjs`,
  `test/integrations/x402-auth-state-v02.test.mjs`

## Reproduce

```text
node packages/x402/auth-state-v02.mjs --packet spec/x402-auth-state-v0.2.json
node scripts/build-x402-auth-state-v02-packet.mjs
node --test test/integrations/x402-auth-state.test.mjs test/integrations/x402-auth-state-v02.test.mjs
```

Offline only; no network, no keys, no funds. `VERIFIED != SAFE`; `PASS != SAFE`.
