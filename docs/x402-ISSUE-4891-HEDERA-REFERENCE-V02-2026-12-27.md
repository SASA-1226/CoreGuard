# x402 issue #4891 - Hedera canonical reference and January rows (v0.2)

**Target:** [x402-foundation/x402#4891](https://github.com/x402-foundation/x402/issues/4891), VoiceScapee comment [8120179014](https://github.com/x402-foundation/x402/issues/4891#issuecomment-8120179014)
**Date:** 2026-12-27
**Status:** additive packet cut over v0.1; offline, caller-supplied evidence only
**Boundary:** no network, no chain client, no signer, no funds, no settlement,
no finality claim. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What VoiceScapee added to the v0.1 packet

v0.1 encoded four open cells and ran 44/44. Her reply added the rail-specific
referent and named five January rows:

- On Hedera, the canonical `tx_hash` reference is the transaction ID as the
  mirror node prints it (`payer-seconds-nanos`), re-checked cold against the
  mirror record with no wallet and no fee.
- Legacy and typed fields stay byte-equal, with both printed on disagreement.
- Observed states append outside `SettleResponse`, five states with
  reference/network/position together, `PENDING` surviving beside a later
  `VERIFIED`, and never licensing a fresh payment.
- January names: `outcome-before-reference`,
  `typed-reference-empty-transaction-malformed`, `canonical-accept-or-hold`,
  `network-mismatch-holds`, `observation-appends-never-licenses`.

v0.1 stays frozen and still runs 44/44; v0.2 is the additive cut.

## 2. What changed in v0.2

| Change | Rule | Row(s) |
|---|---|---|
| Hedera canonical form | `hedera-txid-mirror-dashes`: `^[0-9]+\.[0-9]+\.[0-9]+-[0-9]{1,19}-[0-9]{1,9}$` | `hedera-txid-mirror-dashes-typed` |
| Accept-or-hold on the rail spelling | SDK `payer@seconds.nanos` is not canonical; holds malformed `noncanonical_tx_hash`, never repaired | `canonical-accept-or-hold` |
| Over-long nanos | Ten fraction digits holds malformed; never truncated into another transaction | `hedera-ten-digit-nanos-malformed` |
| Cold re-check named | `checkableFields` prints `record: hedera-mirror-node`, `coldCheck: no_wallet_no_fee` beside `network` | Hedera typed rows |
| Outcome first | Pending row with valid Hedera handle stays pending/non-terminal; handle typed, never success | `outcome-before-reference` |
| Empty-transaction split | Typed `tx_hash` beside empty `transaction` holds malformed; `commitment` may sit beside empty | `typed-reference-empty-transaction-malformed` |
| Disagreement | Both mirror spellings canonical, byte-unequal: hold malformed and print `{legacy, typed}` | `hedera-legacy-typed-disagreement-holds` |
| Network mismatch | Response `hedera:testnet` vs requirements `hedera:mainnet` holds `network_mismatch` | `hedera-network-mismatch-holds` |
| Observation append | Prior `PENDING` survives beside appended `VERIFIED`; reference/network/position together; `licensesFreshPayment: false` in both | `observation-appends-never-licenses` |
| Unknown network still unknown | v0.1 `unsupported-network-unknown` moved from Hedera to `cosmos:cosmoshub-4`; undefined form grades `unknown`, not guessed | `unsupported-network-unknown` |

The rule is taken from the Hedera Mirror Node OpenAPI transaction-ID pattern
(`^(\d+)\.(\d+)\.(\d+)-(\d{1,19})-(\d{1,9})$`) and from the x402 Hedera
mechanism's SDK-to-mirror conversion, which produces
`0.0.x-seconds-nanos`. No raw key, wallet, RPC or mirror call is made here;
the checker only grades caller-supplied strings.

## 3. Measured result

- v0.2 packet: 39 settle vectors + 13 observation vectors = **52/52**,
  58,421 bytes, sha256
  `b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773`.
- Canonical report: 16,277 bytes, sha256
  `6482b0f2e5ee704e9a2a8a6b26519f8ada028b4ec0134b2585ce6e1bd1a5923e`.
- v0.1 baseline: **44/44** unchanged, 13,292 bytes, sha256
  `9d98aa25ea12c55c8d046c8a002b3b60fcc047da7e0079ac6dc773c4e6f9166c`.
- Sync guard: 4/4 (`packet_digest`, `packet_shape`, `v02_runtime`,
  `v01_baseline`). Focused tests: 5/5.
- Negative controls: flipping `canonical-accept-or-hold` to `typed`, clearing
  the printed disagreement, or setting `licensesFreshPayment: true` each fail
  the packet; the v0.1 module still grades the Hedera row `unknown`, proving
  the baseline did not learn the new rule silently.

## 4. Files and reproduce

- Packet: `spec/x402-settlement-reference-v0.2.json`
- Pointer doc: `spec/x402-settlement-reference-v0.2.md`
- Module: `packages/x402/settlement-reference-v02.mjs`
- Builder: `scripts/build-x402-settlement-reference-v02-packet.mjs`
- Sync guard: `scripts/x402-settlement-reference-v02-sync.mjs`
- Tests: `test/integrations/x402-settlement-reference-v02.test.mjs`

```
node packages/x402/settlement-reference-v02.mjs --packet spec/x402-settlement-reference-v0.2.json
node packages/x402/settlement-reference.mjs --packet spec/x402-settlement-reference-v0.1.json
node scripts/x402-settlement-reference-v02-sync.mjs
node --test test/integrations/x402-settlement-reference-v02.test.mjs
```

Offline only; no network, no keys, no funds. `VERIFIED != SAFE`;
`PASS != SAFE`.
