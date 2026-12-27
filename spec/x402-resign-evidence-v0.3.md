# x402 client re-sign evidence gate - v0.3 (frozen)

**Status:** `DRAFT_FROZEN_FOR_REVIEW` - **Date:** 2026-12-27
**Packet id:** `x402-resign-evidence-v0.3` - **Spec id:** `CG-X402-RESIGN-EVIDENCE/1`
**Supersedes:** `x402-resign-evidence-v0.2` (kept unchanged as history)
**Frozen bytes:** [`x402-resign-evidence-v0.3.json`](x402-resign-evidence-v0.3.json) - 82,712 bytes
**Digest:** `f0afa360b75e4b36f100339d0574653d5be0c47e8ff7d567961d9ff159e79345`

This is the third cut of the client-side gate discussed under x402 issues #4253
and #4293. It keeps the v0.2 safe default (an omitted `finalized` holds) and
adds the four pins agreed in the #4293 thread after v0.2:

1. **Cause split.** A lookup that omits `finalized` is
   `finality_undeclared`; a lookup that declares `finalized: false` is
   `finality_declared_unfinalized`; a non-boolean `finalized` is
   `finality_malformed`. Same verdict, different cause, because one asks the
   integrator to add the field and the other asks them to fix the read. A row
   with no recorded cause (including the pre-v0.3 reason
   `rail_lookup_unfinalized`, which named both cases) grades `unknown_cause`
   and is never re-graded into either cause.
2. **Attribution.** `finalized` is a caller-supplied claim. The unlock verdict
   prints as `not_landed_proven_per_caller_claim`, and the claim carries
   `source: "caller"` beside its value with `verifiedByChecker: false`.
   Coverage prints `source: "caller"`; checker findings carry source
   `"checker"` in prose and structure.
3. **Read position.** A coverage claim with no stated read position holds
   (`read_position_absent`), however far past `validUntil` it reaches; a
   malformed read position holds as `read_position_malformed`.
4. **Key binding.** Exact ids bind. Format-equivalent spellings bind only
   under the named, versioned canonicalization `cg-x402-txkey-canon/1`
   (separator spelling for Hedera identities, lowercase for EVM hex hashes,
   whitespace trim only for everything else including case-sensitive base58),
   with raw and canonical printed on both sides and `silentNormalization:
   false`. A duplicate identity (exact, format-equivalent, or both) is
   ambiguous and every copy is flagged. An entry one edit away in the pinned
   near scope is never a match and never absence: it holds, named, and is
   printed to the key supplier only.

## Files

- Packet: `spec/x402-resign-evidence-v0.3.json` - 82,712 bytes, sha256
  `f0afa360b75e4b36f100339d0574653d5be0c47e8ff7d567961d9ff159e79345`.
- Node leg: `packages/x402/resign-evidence-v03.mjs`.
- Python leg: `implementations/python/x402_resign_evidence_v03.py` (stdlib only).
- Sync guard: `scripts/x402-resign-evidence-v03-sync.mjs`.
- Tests: `test/integrations/x402-resign-evidence-v03.test.mjs` and
  `test/canonicalization/x402-resign-evidence-v03-sync.test.mjs`.
- Prior pointers: `spec/x402-resign-evidence-v0.2.md` and
  `spec/x402-resign-evidence-v0.1.md` (historical).
- Report: `docs/x402-ISSUE-4293-NEAR-MATCH-AND-CAUSE-2026-12-27.md`.

## Decision rule

Input: one first-attempt record (`purchaseId`, `network`, `asset`, `payer`,
`amount`, `transactionId`, `validStartTimestamp`, `validDurationSeconds`),
optional result text, optional proposed retry, optional balance observation,
optional rail observation, optional wait observations and server wait policy.

1. **Legacy rows.** An input of the form `{ legacyRow: {...} }` is graded by
   `gradeLegacyRow`. No recorded cause, or the old reason
   `rail_lookup_unfinalized`, grades `unknown_cause`; `regradePermitted` is
   false.
2. **Attempt validation.** `validUntil = validStartTimestamp +
   validDurationSeconds` in exact nanoseconds. Malformed attempt is rejected
   with no retry.
3. **Result text is ignored.** It prints `resultTextIgnored: true` and never
   changes the decision.
4. **Balance evidence.** Decimal integer strings bound by `asset` and `payer`;
   `before - after == amount` is settled evidence. Any other delta is
   `not_observed` and does not license a retry.
5. **Rail identity binding.** With the caller key `K`:
   - exact entries are rail entries with `transactionId === K`;
   - format-equivalent entries are other entries whose
     `cg-x402-txkey-canon/1` canonical form equals `canonical(K)`;
   - two or more identity entries (any mix) are `ambiguous`; every copy is
     listed in `railBindingPrint.copies` with raw and canonical forms;
   - one identity entry binds: `exact` or `format_equivalent`. A
     format-equivalent binding prints `rawKey`, `canonicalKey`, `rawEntryId`,
     `canonicalEntryId`, canonicalization id and version,
     `rawAndCanonicalPrinted: true`, `silentNormalization: false`;
   - a bound entry needs a valid `consensusTimestamp`; `SUCCESS` is settled,
     any other non-empty result is `landed_failed`; an unreadable bound row is
     a `rail_malformed` conflict.
6. **Near entries.** Only when zero identity entries exist: every rail entry
   at Levenshtein distance exactly 1 from `K` over the raw `transactionId`
   field (scope pinned in `nearScope`; fold-covered spellings never reach this
   branch). One near entry: `near_entry_present`; more than one:
   `near_entries_ambiguous`. Both hold, list the entries in `nearEntries`
   with `nearPrintAudience: "key_supplier_only"`, and never reach the absence
   path.
7. **Absence path.** Zero identity entries and zero near entries:
   - no `lookup`: `coverage_absent`;
   - malformed lookup or coverage: `lookup_malformed`;
   - `coveredThroughConsensusTimestamp` and
     `coverageMinusValidUntilSeconds` print beside the row;
   - `finalized` absent: `finality_undeclared`;
   - `finalized` non-boolean: `finality_malformed`;
   - `finalized: false`: `finality_declared_unfinalized`;
   - coverage short of `validUntil`: `absent_within_coverage`;
   - `lookup.readPosition` absent: `read_position_absent`; malformed (requires
     non-empty `node` and ISO-8601 UTC second `at`): `read_position_malformed`;
   - all present and coverage at or past `validUntil`:
     `absent_after_coverage`, which unlocks
     `not_landed_proven_per_caller_claim`.
8. **Conflict and decision.** Contradictory settled balance vs negative rail
   evidence, or malformed balance/rail evidence, is `evidence_conflict`.
   Positive settled evidence wins over holds. Only
   `not_landed_proven_per_caller_claim` and `landed_failed` set
   `resignPermitted: true`.
9. **Public summary.** `branchSummary` prints the pinned `nearScope`,
   `absenceClaims`, `absenceClaimsWithNearEntry`, and the ratio; it carries no
   near entry ids. `publicReport` redacts near entry ids per case.

## Vectors (28)

1. `same-payload-retry-unknown-hold`
2. `result-text-success-is-not-evidence`
3. `fresh-signature-absent-short-coverage`
4. `fresh-signature-absent-after-coverage-finalized-claim`
5. `ghost-failure-result-says-failed-balance-moved`
6. `ghost-failure-result-says-failed-rail-success`
7. `balance-settled-vs-rail-absent-after-coverage-conflict`
8. `rail-landed-failed-result`
9. `rail-other-transaction-not-bound`
10. `balance-unchanged-is-not-proof-of-never-landed`
11. `unknown-coverage-hold-with-wait-observations`
12. `rail-duplicate-exact-entries-ambiguous`
13. `rail-matching-entry-missing-consensus-timestamp`
14. `malformed-attempt-rejected`
15. `finality-field-omitted-holds`
16. `finality-declared-false-holds`
17. `finality-malformed-string-holds`
18. `finalized-coverage-without-read-position-holds`
19. `read-position-malformed-holds`
20. `format-equivalent-mirror-dash-binds-printed`
21. `format-equivalent-duplicate-copies-ambiguous`
22. `near-entry-one-edit-holds-named`
23. `near-entries-multiple-ambiguous`
24. `genuinely-different-id-no-near-entry-unlocks`
25. `evm-format-equivalent-uppercase-binds-printed`
26. `evm-one-digit-different-holds-named`
27. `legacy-row-without-hold-cause-grades-unknown-cause`
28. `legacy-row-with-explicit-cause-preserved`

## Checks run

Both legs run the frozen 28-vector packet and print one canonical JSON line
with sorted keys: 28/28, 39,514 bytes, report sha256
`838096f2df6a278291bb2a5db270619dbdf2ffbb6d093b8d730abeaf720aa915`. The sync
guard confirms the packet digest, shape and byte-identical Node/Python report
(3/3). Tests add negative controls: a mutated near-entry verdict fails the
packet and the guard; a near entry cannot be removed without letting the same
lookup unlock; a changed digit never folds; a format-equivalent binding always
prints raw beside canonical; public summaries never carry near entry ids.

## Boundary

Caller-supplied money-side evidence only. No network, no signer, no
facilitator, no mirror-node call, no settlement and no finality claim. An
explicit `finalized: true` is a caller declaration, not a verifier-established
fact. A result message is never evidence. Near-entry ids are printed to the
party who supplied the search key only. `VERIFIED != SAFE`; `PASS != SAFE`.
This is an additive packet cut: it does not change `CG-X402-IDEM/1`,
`CG-X402-RECON/0`, `x402-two-authorities-v0.2`,
`x402-settlement-outcome-v0.6`, `x402-resign-evidence-v0.1` or
`x402-resign-evidence-v0.2`.
