# x402 issue #4293 - near-entry holds, hold causes and attribution (v0.3)

**Target:** [x402-foundation/x402#4293](https://github.com/x402-foundation/x402/issues/4293) (thread around [issue comment 8069160756](https://github.com/x402-foundation/x402/issues/4293#issuecomment-8069160756))
**Date:** 2026-12-27
**Status:** draft reference packet + dual-leg implementation; offline, caller-supplied evidence only
**Boundary:** no network, no signer, no facilitator, no funds, no settlement, no finality or production claim. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What the thread pinned after v0.2

After the v0.2 cut defaulted omitted finality to hold, four things were pinned
on the same thread:

- **Cause split.** Undeclared finality (`finalized` absent) and declared
  unfinalized (`finalized: false`) get the same verdict but different causes:
  one repair is to add the field, the other to fix the read. A pre-v0.3 row
  with no cause (and the old reason `rail_lookup_unfinalized`, which named
  both) grades `unknown_cause` and is never re-graded into either.
- **Attribution.** `finalized` is a caller-supplied claim. The unlock prints
  as `not_landed_proven_per_caller_claim`, with source beside value
  (`source: "caller"`, `verifiedByChecker: false`), and a read position named
  beside coverage: a coverage claim with no read position holds however far
  past `validUntil` it reaches.
- **Near entry, not normalization.** Searching the rail by the caller's key
  can come back empty because the key itself is one edit off (the measured
  shape: 2 of 2,322 agent-reported ids one character short). A rail entry at
  edit distance 1 from the key is neither a match nor absence: it holds,
  named to the key supplier only, and never reaches the absence proof.
- **Format-equivalent is not near.** Case, surrounding whitespace and
  separator spelling can name the same transaction (Hedera mirror dashes
  `0.0.1001-1766188800-000000000` vs SDK `0.0.1001@1766188800.000000000`;
  EVM hex casing). They may bind only under a named, versioned
  canonicalization with raw and canonical printed on both sides. A different
  digit is never folded. Duplicate copies of one identity flag every copy.

## 2. What CoreGuard added

`x402-resign-evidence-v0.3` is a new frozen packet; v0.1 and v0.2 stay in the
tree unchanged. Both legs carry the same rules.

Files:

- Packet: `spec/x402-resign-evidence-v0.3.json` - 82,712 bytes, sha256
  `f0afa360b75e4b36f100339d0574653d5be0c47e8ff7d567961d9ff159e79345`.
- Pointer doc: `spec/x402-resign-evidence-v0.3.md`.
- Node leg: `packages/x402/resign-evidence-v03.mjs`.
- Python leg: `implementations/python/x402_resign_evidence_v03.py` (stdlib only).
- Sync guard: `scripts/x402-resign-evidence-v03-sync.mjs`.
- Tests: `test/integrations/x402-resign-evidence-v03.test.mjs` (5) and
  `test/canonicalization/x402-resign-evidence-v03-sync.test.mjs` (2).

### 2.1 Hold causes and the unlock row

| Row | Verdict | Cause / reason | Retry permitted |
|---|---|---|---|
| `finalized` absent, coverage past `validUntil` | `pending_unknown` | `finality_undeclared` / `rail_finality_undeclared` | no |
| `finalized: false` | `pending_unknown` | `finality_declared_unfinalized` / `rail_finality_declared_unfinalized` | no |
| `finalized: "true"` (non-boolean) | `pending_unknown` | `finality_malformed` / `rail_finality_malformed` | no |
| `finalized: true`, coverage short of `validUntil` | `pending_unknown` | `coverage_short` / `rail_absent_within_coverage` | no |
| `finalized: true`, coverage past, no read position | `pending_unknown` | `read_position_absent` / `rail_read_position_absent` | no |
| `finalized: true`, coverage past, malformed read position | `pending_unknown` | `read_position_malformed` / `rail_read_position_malformed` | no |
| `finalized: true`, coverage at/past, read position stated, no near entry | `not_landed_proven_per_caller_claim` | `rail_absent_after_coverage_under_caller_finality_claim` | yes |
| legacy row with no cause or old `rail_lookup_unfinalized` | `legacy_row_not_regradable` | `unknown_cause` | no |

The unlocked row prints `finalityClaim: { present: true, value: true,
source: "caller", verifiedByChecker: false }`, `coverageClaim: { coveredThrough,
source: "caller" }`, and `readPosition: { node, at, source: "caller" }`.

### 2.2 Key binding classes

| Class | Status | What prints | Outcome |
|---|---|---|---|
| exact | bound | `railBinding: "exact"` | settled or landed failed by bound result |
| format-equivalent | bound | `railBinding: "format_equivalent"` plus raw and canonical key/entry, canonicalization id and version, `rawAndCanonicalPrinted: true`, `silentNormalization: false` | settled or landed failed |
| duplicate copies (exact, format-equivalent, or both) | `ambiguous` | every copy listed in `railBindingPrint.copies` with raw and canonical | hold |
| one near entry (Levenshtein 1) | `near_entry_present` | `nearEntries` named, `nearPrintAudience: "key_supplier_only"`, scope tuple | hold |
| multiple near entries | `near_entries_ambiguous` | all near entries named | hold |
| zero identity, zero near | absence path | coverage, finality claim, read position | see 2.1 |

The named canonicalization is `cg-x402-txkey-canon/1` (version 1): trim
leading/trailing ASCII whitespace; for Hedera-shaped identities fold mirror
dashes and SDK `@`/`.` separators only (fraction digits unchanged, so a lost
trailing digit is not folded); for `0x` + 64 hex fold the `0X` prefix and hex
case to lowercase; everything else (including case-sensitive base58) is only
trimmed. A one-digit difference changes the canonical form and is never
folded.

The pinned near scope is `fields: ["transactionId"]`, metric `levenshtein`,
distance 1, measured on the raw key with fold-covered spellings already
consumed by the format-equivalent branch. The packet's `branchSummary` prints
that scope beside `absenceClaims: 14`,
`absenceClaimsWithNearEntry: 3`, `nearBranchRatio: "3/14"` and carries no
near entry ids; `publicReport()` redacts them per case.

## 3. Measured result

Both legs run the frozen 28-vector packet and print one canonical JSON line
with sorted keys: **28/28**, 39,514 bytes, report sha256
`838096f2df6a278291bb2a5db270619dbdf2ffbb6d093b8d730abeaf720aa915`. Node and
Python output are byte-identical. The guard checks `packet_digest`,
`packet_shape` and `runtime_parity`: 3/3. Focused tests: 7/7.

The load-bearing checks are negative controls: with the same finalized,
covered and positioned lookup, one near entry keeps the row at hold while
removing that entry lets it unlock; a changed digit never folds; a
format-equivalent binding always carries raw beside canonical; a mutated
near-entry expectation fails the packet and the guard; public summaries never
carry near entry ids.

## 4. Reproduce

Regenerate both legs (identical canonical JSON):

    node packages/x402/resign-evidence-v03.mjs --packet spec/x402-resign-evidence-v0.3.json
    python3 implementations/python/x402_resign_evidence_v03.py --packet spec/x402-resign-evidence-v0.3.json

Run the guard and focused tests:

    node scripts/x402-resign-evidence-v03-sync.mjs
    node --test test/integrations/x402-resign-evidence-v03.test.mjs test/canonicalization/x402-resign-evidence-v03-sync.test.mjs

Offline only: no network, no keys, no funds. `VERIFIED != SAFE`.
