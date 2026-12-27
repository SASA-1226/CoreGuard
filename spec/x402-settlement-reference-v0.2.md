# x402 settlement reference and observation record - v0.2 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-settlement-reference-v0.2` - **Spec id:** `CG-X402-SETTLEMENT-REFERENCE/1`
**Supersedes:** `x402-settlement-reference-v0.1` (kept unchanged as history)
**Frozen bytes:** [`x402-settlement-reference-v0.2.json`](x402-settlement-reference-v0.2.json) - 58,421 bytes
**Digest:** `b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773`

Additive over v0.1 after VoiceScapee's reply in x402 issue #4891
(comment 8120179014). v0.1 stays in the tree and still runs 44/44 with the
v0.1 module.

## What v0.2 adds

1. **Hedera canonical `tx_hash` form.**
   - `hedera:*` now has a defined referent: the transaction ID as the mirror
     node prints it, `payer-seconds-nanos` with dashes:
     `^[0-9]+\.[0-9]+\.[0-9]+-[0-9]{1,19}-[0-9]{1,9}$`.
   - The SDK `payer@seconds.nanos` spelling is not canonical on the wire and
     holds malformed (`noncanonical_tx_hash`); accept-or-hold never repairs it.
   - Checkable fields print `record: hedera-mirror-node` and
     `coldCheck: no_wallet_no_fee` beside `network`: anyone can re-check the
     mirror record cold with no wallet and no fee.
   - A ten-digit nanos spelling holds malformed; never truncated into a
     different transaction.
   - A network with no defined form still grades `unknown`; the v0.1
     `unsupported-network-unknown` row moved to `cosmos:cosmoshub-4`.

2. **January rows as named vectors beside the v0.1 rows.**
   - `outcome-before-reference` — pending SettleResponse with a valid Hedera
     handle stays pending/non-terminal; handle is typed, never success.
   - `typed-reference-empty-transaction-malformed` — typed `tx_hash` beside
     empty `transaction` holds malformed; `commitment` may still sit beside
     empty.
   - `canonical-accept-or-hold` — SDK `@/.` spelling holds malformed, never
     repaired.
   - `hedera-network-mismatch-holds` — response `hedera:testnet` vs
     requirements `hedera:mainnet` holds `network_mismatch`.
   - `observation-appends-never-licenses` — prior `PENDING` survives beside
     appended `VERIFIED`; reference/network/position printed together;
     `licensesFreshPayment: false` in both entries.

   The existing v0.1 vectors already carried `network-mismatch-holds`,
   `legacy-typed-disagreement-holds`, `settlement-pending-hash-not-success`,
   `failed-reverted-hash-typed` and `append-preserves-prior-state`; v0.2
   adds the Hedera spellings and the named January rows without editing them.

## Measured result

- Packet: 39 settle vectors + 13 observation vectors = 52, 52/52 pass;
  58,421 bytes, sha256
  `b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773`.
- Canonical report: 16,277 bytes, sha256
  `6482b0f2e5ee704e9a2a8a6b26519f8ada028b4ec0134b2585ce6e1bd1a5923e`.
- v0.1 baseline unchanged: 44/44, 13,292 bytes, sha256
  `9d98aa25ea12c55c8d046c8a002b3b60fcc047da7e0079ac6dc773c4e6f9166c`.
- Sync guard: 4/4 (`packet_digest`, `packet_shape`, `v02_runtime`,
  `v01_baseline`).
- Focused tests: 5/5.

## Files

- Packet: `spec/x402-settlement-reference-v0.2.json`
- This file: `spec/x402-settlement-reference-v0.2.md`
- Module: `packages/x402/settlement-reference-v02.mjs`
- Builder: `scripts/build-x402-settlement-reference-v02-packet.mjs`
- Sync guard: `scripts/x402-settlement-reference-v02-sync.mjs`
- Tests: `test/integrations/x402-settlement-reference-v02.test.mjs`
- Write-up: `docs/x402-ISSUE-4891-HEDERA-REFERENCE-V02-2026-12-27.md`

## Boundary

Offline reference grader and observation record only. No network, no chain
client, no signer, no settlement and no finality claim. A reference names
what to look up; outcome comes from `success` + `errorReason` first. Only
`VERIFIED` is actionable; no observation state licenses a fresh payment.
`VERIFIED != SAFE`; `PASS != SAFE`.
