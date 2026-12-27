# x402 PR #4913 - Solana 64-byte base58 and rule 7 seam (v0.3)

**Target:** [x402-foundation/x402#4913](https://github.com/x402-foundation/x402/pull/4913)
**Comment:** minia2auk confirmation of `e3dc7aaa` in [8126497297](https://github.com/x402-foundation/x402/pull/4913#issuecomment-8126497297); XFuel-Lab fold of both notes in [8125506836](https://github.com/x402-foundation/x402/pull/4913#issuecomment-8125506836)
**Date:** 2026-12-27
**Status:** additive frozen packet + implementation; offline, caller-supplied records only
**Boundary:** no network, chain client, signer, settlement or finality claim. Solana examples are synthetic byte encodings, not chain data. No partnership, endorsement or adoption is claimed. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What changed in the PR and what CoreGuard found

PR #4913 folded two notes at `e3dc7aaa` and minia2auk confirmed §5.3.3 with
no remaining issues:

1. `:285` now calls the Solana `tx_hash` "the 64-byte transaction signature
   encoded in base58", dropping the loose 64-character floor.
2. Rule 7 adds that a recognized binding or network with no defined canonical
   form grades `unknown` (not `malformed`).

Our v0.2 fixture encoded the earlier wording with a regex
`^[1-9A-HJ-NP-Za-km-z]{64,88}$`. That regex still accepts a 64-character
base58 string that decodes to only 47 bytes. Length is not the primitive;
decoded byte length is. v0.3 replaces the regex check with base58 decoding
and requires exactly 64 decoded bytes, with no character-length floor or
ceiling.

For the rule 7 seam, v0.2 had only "unrecognized commitment scheme -> unknown"
while rule 6 assumed every recognized binding had a form. v0.3 adds explicit
recognition inputs so a recognized binding or network with no defined form
returns `unknown` (`hold: false`, `actionable: false`), never `malformed`.

## 2. What v0.3 adds

Frozen packet `x402-settlement-reference-v0.3` (`CG-X402-SETTLEMENT-REFERENCE/1`),
additive to v0.2 and v0.1, both untouched:

- Packet: `spec/x402-settlement-reference-v0.3.json` - 70,669 bytes, sha256
  `7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57`.
- Pointer doc: `spec/x402-settlement-reference-v0.3.md`.
- Module: `packages/x402/settlement-reference-v03.mjs`.
- Builder: `scripts/build-x402-settlement-reference-v03-packet.mjs`.
- Guard: `scripts/x402-settlement-reference-v03-sync.mjs`.
- Tests: `test/integrations/x402-settlement-reference-v03.test.mjs` (6).

### 2.1 Solana rows (6 including the re-described v0.2 row)

- 88 `5`s (existing row): decoded 64 bytes, typed, `decodedBytes: 64`.
- 64 `1`s: 64 zero bytes, decoded 64 bytes, typed.
- 63 `1`s + `2`: 63 zero bytes + `0x01`, 64 characters, decoded 64 bytes,
  typed; proves a short canonical encoding is valid when decoded length is 64.
- 64 `5`s: decoded 47 bytes, **malformed** `noncanonical_tx_hash`; v0.2 still
  types it under its frozen regex, v0.3 holds it. Tested against both modules.
- 89 `5`s: decoded 65 bytes, malformed; no ceiling needed.
- 87 `5`s + `0`: not base58, malformed.

`canonicalRule` is `solana-signature-base58-64bytes`; `checkableFields` is
`{network, decodedBytes: 64}`. Nothing is padded or truncated.

### 2.2 Rule 7 seam rows (4 new + 1 side check)

- `prose-only` in `knownSchemes` as `null`: unknown
  `recognized_binding_without_canonical_form`, hold false, not malformed.
- Same recognized binding beside an empty transaction (allowed for
  `commitment`): still unknown, not malformed.
- `cosmos:cosmoshub-4` listed in `recognizedNetworks`: unknown
  `recognized_network_without_canonical_form`, hold false, not malformed.
- Same network via wildcard `cosmos:*`: same unknown.
- `hex8` with a supplied pattern `^[0-9a-f]{8}$` on `deadbeef`: typed, showing
  the recognized-with-form path still types.
- Existing absent scheme (`commitment_scheme_unrecognized`) and unrecognized
  network (`canonical_form_undefined_for_network`) stay unknown, not
  malformed.

## 3. Measured checks

- 49 settle vectors + 13 observation vectors = 62, **62/62** pass.
- Canonical report: 19,891 bytes, sha256
  `e63bf250c65333e9ff876631082d1563c341e69c27493fff1f5a5160f32fa0b5`.
- Guard **5/5**: `packet_digest`, `packet_shape`, `v03_runtime`,
  `v02_baseline`, `v01_baseline`.
- v0.2 stays frozen: 58,421 bytes, sha256
  `b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773`, 52/52.
- v0.1 stays frozen: 47,794 bytes, sha256
  `6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276`, 44/44.
- Focused tests: 11/11 (v0.3 6/6 + v0.2 5/5). Mutating a Solana expectation
  to typed, a rule 7 expectation to malformed, or a recognized-network row's
  hold flag each makes the v0.3 run fail exactly 1 vector.
- All observation rows keep `licensesFreshPayment: false`.

Reproduce:

```text
node packages/x402/settlement-reference-v03.mjs --packet spec/x402-settlement-reference-v0.3.json
node scripts/x402-settlement-reference-v03-sync.mjs
node --test test/integrations/x402-settlement-reference-v03.test.mjs test/integrations/x402-settlement-reference-v02.test.mjs
```

Offline only. A grade names a shape or canonical-form outcome, not truth.
`VERIFIED != SAFE`; `PASS != SAFE`.
