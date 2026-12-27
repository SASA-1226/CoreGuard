# x402 settlement reference - v0.3 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-settlement-reference-v0.3` - **Spec id:** `CG-X402-SETTLEMENT-REFERENCE/1`
**Supersedes:** `x402-settlement-reference-v0.2` (`x402-settlement-reference-v0.1` and `v0.2` stay frozen as history)
**Frozen bytes:** [`x402-settlement-reference-v0.3.json`](x402-settlement-reference-v0.3.json) - 70,669 bytes
**Digest:** `7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57`

Additive over v0.2 after PR #4913 commit `e3dc7aaa`, where XFuel-Lab folded
the two remaining notes and minia2auk confirmed §5.3.3 with no remaining
issues (comment [8126497297](https://github.com/x402-foundation/x402/pull/4913#issuecomment-8126497297)):

1. Solana `tx_hash` wording is now "the 64-byte transaction signature encoded
   in base58", with no lower or upper character-length floor.
2. Rule 7 now states that a recognized binding or network with no defined
   canonical form grades `unknown` (not `malformed`), closing the seam against
   rule 6's accept-or-hold clause.

## 1. Solana `tx_hash`: decoded byte length, not character count

The primitive is 64 bytes. Character length alone admits strings that are not
signatures: `"5"` repeated 64 times is valid base58 but decodes to 47 bytes.
v0.3 defines `solana:*` `tx_hash` as:

- base58 alphabet only (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`);
- decoded byte length **exactly 64**;
- no character-length floor or ceiling; canonical encodings fall in 64-88
  characters depending on leading zero bytes.

`canonicalRule` is `solana-signature-base58-64bytes`; `checkableFields` prints
`{ network, decodedBytes: 64 }`. Nothing is padded, truncated or re-encoded.
v0.2's length regex `{64,88}` is left untouched in the frozen v0.2 packet,
where the 47-byte string still grades `typed`; v0.3 holds it `malformed`. That
difference is tested directly.

Rows:

- `solana-signature-base58-typed` - 88 `5`s, decoded 64 bytes, re-described
  with `decodedBytes: 64`.
- `solana-64zero-bytes-base58-typed` - 64 `1`s (64 zero bytes).
- `solana-leading-zero-byte-short-base58-typed` - 63 `1`s + `2`
  (63 zero bytes + `0x01`), 64 characters, decoded 64 bytes.
- `solana-64char-base58-decodes-short-malformed` - 64 `5`s, decoded 47 bytes.
- `solana-89char-base58-decodes-65bytes-malformed` - 89 `5`s, decoded 65 bytes.
- `solana-base58-nonalphabet-malformed` - contains `0`, not base58.

## 2. Rule 7 seam: recognized binding or network without a form

Rule 6 assumes a canonical form exists for the type; rule 7 used to grade
only an unrecognized binding as `unknown`. A recognized binding (or network)
with no defined canonical form now grades `unknown`, not `malformed`, with
`hold: false` and `actionable: false`. There is no form for the value to fail.

Inputs:

- `knownSchemes`: map of scheme id to a canonical-form regex string. `null` or
  `""` means the binding is recognized but defines no canonical form.
  - present string -> rule `commitment-scheme:<id>`, pattern check.
  - present `null` / `""` -> `unknown`, reason
    `recognized_binding_without_canonical_form`.
  - absent -> `unknown`, reason `commitment_scheme_unrecognized`.
- `recognizedNetworks`: optional array of recognized network ids or namespace
  wildcards (`"cosmos:*"`). An unsupported network that is recognized grades
  `unknown`, reason `recognized_network_without_canonical_form`; an
  unrecognized one keeps `canonical_form_undefined_for_network`. Both are
  `unknown`, `hold: false`, never `malformed`.

Rows:

- `recognized-binding-without-canonical-form-unknown` - scheme `prose-only`,
  `knownSchemes: {"prose-only": null}`.
- `recognized-binding-without-canonical-form-empty-transaction-unknown` -
  same binding beside an empty transaction (allowed for `commitment`).
- `recognized-network-without-canonical-form-unknown` - `cosmos:cosmoshub-4`
  listed in `recognizedNetworks`.
- `recognized-network-family-without-canonical-form-unknown` - listed as
  `cosmos:*`.
- `commitment-known-scheme-pattern-typed` - `hex8` with pattern
  `^[0-9a-f]{8}$` on `deadbeef`, confirming a recognized binding with a form
  still types.
- Existing `unknown-commitment-scheme-unknown` and
  `unsupported-network-unknown` stay `unknown` with their prior reasons.

## 3. Vectors and measured checks

49 settle vectors + 13 observation vectors = **62**, 62/62 pass. Packet 70,669
bytes, sha256
`7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57`.
Canonical report: 19,891 bytes, sha256
`e63bf250c65333e9ff876631082d1563c341e69c27493fff1f5a5160f32fa0b5`.

Guard 5/5: `packet_digest`, `packet_shape`, `v03_runtime`, `v02_baseline`,
`v01_baseline`. v0.2 stays 52/52 frozen at 58,421 bytes, sha256
`b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773`; v0.1 stays
44/44 frozen at 47,794 bytes, sha256
`6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276`.
Focused tests: 11/11 (v0.3 6/6, v0.2 5/5).

## Files

- Packet: `spec/x402-settlement-reference-v0.3.json`
- This file: `spec/x402-settlement-reference-v0.3.md`
- Module: `packages/x402/settlement-reference-v03.mjs`
- Builder: `scripts/build-x402-settlement-reference-v03-packet.mjs`
- Sync guard: `scripts/x402-settlement-reference-v03-sync.mjs`
- Tests: `test/integrations/x402-settlement-reference-v03.test.mjs`
- Write-up: `docs/x402-PR4913-SOLANA-64BYTE-AND-RULE7-2026-12-27.md`

## Boundary

Offline reference grader and observation record only. No network, no chain
client, no signer, no settlement and no finality claim. Solana examples are
synthetic byte encodings, not chain data. A reference names what to look up;
outcome comes from `success` + `errorReason` first. Only `VERIFIED` is
actionable; no observation state licenses a fresh payment. `VERIFIED != SAFE`;
`PASS != SAFE`.
