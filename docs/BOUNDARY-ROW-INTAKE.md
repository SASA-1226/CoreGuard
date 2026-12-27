# Boundary row intake gate (v0.1) - January lane

**Packet:** `spec/boundary-row-intake-v0.1.json` (`CG-BOUNDARY-ROW-INTAKE/1`) - 10,113 bytes, sha256 `dbfee1406d7f20d1b1ba29857141228b7488ec8058246204f4248a3fb08cc1df`
**Checker:** `examples/three-way-boundary/row-intake.mjs`
**Tests:** `test/integrations/boundary-row-intake.test.mjs` (6) + `test/integrations/boundary-row-intake-january.test.mjs` (8: appendix, determinism self-test and six January rule rows)
**Issue code appendix:** `spec/boundary-row-intake-issue-codes-v1.json` (`CG-BOUNDARY-ROW-INTAKE/1-A`) - 80 codes, sha256 `eb6b2b337ef2430a49f3b3bde824fc50089370ba03c76fb0df5faa71f45100bc`
**Source thread:** [agentic-commerce-protocol#329 comment 8095329132](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/329#issuecomment-8095329132)

## What this is

VoiceScapee offered rows in the joint-table shape and named the rules that make
a row trustworthy: credit in the row pinned to source, the annotation boundary
enforced in code (a native VAR/1 status claim is a named test failure), the
recorded-not-hidden non-zero exit kept in the same column as the pass, settled
/ delivered / accepted as separate states, vector author and cross-check runner
credited separately, digest recomputation from the manifest alone, and
disagreements published beside matches.

This gate is the receiving lane for those rows. It does not run participant
code and makes no network call. The two `sample_rows` in the packet are
illustrative samples of the shape, not VoiceScapee's January rows and not
VoiceScapee, Hedera or any participant data.

## Row shape

- `id`, `participant`, `layer`, `evidence_kind`, `native_var1_fixture`,
  `feeds: "three_way_boundary_tests"`, `outcome`, `annotation`, `replay`.
- `layer`: `offline_signature_integrity` or `rail_settlement_observation`.
- `evidence_kind`: `native_var1_fixture` (CoreGuard only),
  `native_settlement_receipt_evidence` (rail layer only), or
  `verifier_divergence_evidence` (offline layer only).
- `states`: `settled`, `delivered`, `accepted` - each
  `{ proven, evidence_kind, evidence_ref }`.
- `state_separation`: the required sentence is "settled, delivered and accepted are separate states; a row that proves one is not read as proving the others".
- `pinned`: `repo`, `commit` (40 hex), `path`, `tree_files`, `tree_sha256`,
  `manifest: [{ path, sha256 }]`. `tree_sha256` is recomputed from the manifest
  alone as sha256 over sorted `"<file sha256>  <path>\n"` lines.
- `credits`: `vector_author` and `crosscheck_runner`, each `{ name, source }`.
- `checks`: `[{ name, command, exit_code, expected_exit, reason,
  cases_passed, cases_failed, summary }]`.
- `disagreements`: `[{ case_id, expected, observed, verifier_a, verifier_b,
  published, note }]`.
- `does_not_cover`: must name native VAR/1 approval receipts, hosted gate
  decisions, independent clocks, delivery state and acceptance state.

## Rules enforced by name

- A non-CoreGuard row with `native_var1_fixture: true` or evidence kind
  `native_var1_fixture` fails (`PARTICIPANT_CLAIMS_NATIVE_VAR1`,
  `NON_CORE_GUARD_NATIVE_VAR1_KIND`, `EVIDENCE_KIND_NATIVE_MISMATCH`). Only a
  CoreGuard row may claim native VAR/1 fixture status.
- A non-CoreGuard annotation without "not a native VAR/1 fixture" fails
  (`ANNOTATION_MISSING_NOT_NATIVE_VAR1`).
- Settlement receipt rows stay on `rail_settlement_observation`, prove
  `settled`, and must not prove `delivered` or `accepted`
  (`SETTLEMENT_ROW_LAYER_INVALID`, `SETTLEMENT_ROW_SETTLED_NOT_PROVEN`,
  `SETTLEMENT_ROW_PROVES_DELIVERED`, `SETTLEMENT_ROW_PROVES_ACCEPTED`).
- Divergence rows stay on `offline_signature_integrity` and prove no settled,
  delivered or accepted state (`DIVERGENCE_ROW_LAYER_INVALID`,
  `DIVERGENCE_ROW_PROVES_STATE`).
- A proven state without evidence fails (`PROVEN_STATE_WITHOUT_EVIDENCE`); an
  unproven state carrying evidence fails (`UNPROVEN_STATE_HAS_EVIDENCE`).
- `tree_sha256` drift, manifest count drift, duplicate manifest paths and a bad
  commit fail (`ROW_TREE_DIGEST_MISMATCH`, `MANIFEST_COUNT_MISMATCH`,
  `MANIFEST_DUPLICATE_PATH`, `PIN_COMMIT_INVALID`).
- A combined credit or a missing credit role fails (`CREDIT_NOT_SPLIT`,
  `CREDIT_SPLIT_MISSING`, `CREDIT_FIELD_MISSING`).
- A recorded non-zero exit keeps its printed reason and summary `RECORDED`,
  never `PASS` (`RECORDED_EXIT_REASON_MISSING`, `RECORDED_EXIT_NOT_RECORDED`).
  A green summary over failed cases fails (`GREEN_SUMMARY_OVER_FAILURE`), and
  an exit mismatch fails (`CHECK_EXIT_MISMATCH`).
- `outcome: "match"` carries no disagreements (`MATCH_ROW_HAS_DISAGREEMENT`);
  `outcome: "divergence_observed"` carries at least one published disagreement
  with distinct verifiers and differing expected/observed values
  (`DISAGREEMENT_NOT_PUBLISHED`, `DISAGREEMENT_UNPUBLISHED`,
  `DISAGREEMENT_NOT_A_DIFFERENCE`, `DISAGREEMENT_VERIFIERS_NOT_DISTINCT`).

## Sample rows (illustrative only)

1. `sample-hedera-shape-settlement-mirror` - `rail_settlement_observation`,
   `native_settlement_receipt_evidence`, `native_var1_fixture: false`, settled
   proven by a mirror record, delivered and accepted unproven, outcome `match`,
   a passing check, tree digest over a two-file sample manifest.
2. `sample-hedera-shape-small-order-divergence` - `offline_signature_integrity`,
   `verifier_divergence_evidence`, `native_var1_fixture: false`, no state
   proven, one passing check and one recorded non-zero exit (exit 1 expected 1,
   summary `RECORDED`, reason printed), one published disagreement between two
   distinct sample verifiers.

Both use `participant: "illustrative-..."`, `sample: true`, and sample author
and runner credits. They make no claim about Hedera, VoiceScapee, CoreGuard
VAR/1 or any participant.

## Run it

    node examples/three-way-boundary/row-intake.mjs
    node examples/three-way-boundary/row-intake.mjs --rows <participant-rows.json> --json
    node examples/three-way-boundary/row-intake.mjs --codes
    node examples/three-way-boundary/row-intake.mjs --codes --json

`--rows` accepts a JSON array, or an object with `rows[]` or `sample_rows[]`.
Exit codes: 0 PASS, 1 named issues, 2 usage/read error. The JSON output carries
`counts`, per-row provenance (`proven_states`, `tree_sha256`, credits, checks,
disagreements) and the printed boundary.

## Determinism self-test

On every invocation (sample packet or `--rows`), the gate recomputes each
sample row's `tree_sha256` from its manifest alone with `manifestDigest` and
asserts it equals the pinned `tree_sha256` and `tree_files`. The result prints
on the text summary and in `self_test` in `--json`; a mismatch fails the run
with `SELF_TEST_SAMPLE_DIGEST_MISMATCH:<row>` or
`SELF_TEST_SAMPLE_FILES_MISMATCH:<row>`.

<!-- ISSUE-CODES:START -->
## Appendix A - Issue codes (published vocabulary)

**Appendix packet:** `spec/boundary-row-intake-issue-codes-v1.json` (`CG-BOUNDARY-ROW-INTAKE/1-A`) - 80 codes.

The gate emits named codes, never unlabelled booleans. A row author can pre-flight locally against these names; a reviewer can cite a code instead of re-describing the failure. `node examples/three-way-boundary/row-intake.mjs --codes` prints this list, and `--codes --json` prints it as JSON.

A code names a shape or annotation failure. It is not a truth verdict: intake does not run participant code, call a mirror, or call a row true.

| Code | Scope | Meaning |
|---|---|---|
| `ANNOTATION_MISSING` | Row | The row annotation is missing or empty. |
| `ANNOTATION_MISSING_NOT_NATIVE_VAR1` | Row | A non-CoreGuard annotation does not say 'not a native VAR/1 fixture'. |
| `CHECKS_MISSING` | Row | The checks list is missing or empty. |
| `CHECK_ENTRY_INVALID` | Row | A check entry is not an object or lacks name, command or string reason. |
| `CHECK_EXIT_MISMATCH` | Row | exit_code differs from expected_exit. |
| `CHECK_FIELD_INVALID` | Row | exit_code, expected_exit, cases_passed or cases_failed is not a non-negative integer. |
| `CHECK_SUMMARY_INVALID` | Row | summary is not PASS/RECORDED/FAIL, or it disagrees with the exit and failed-case counts. |
| `CREDIT_FIELD_MISSING` | Row | A credit role lacks name or source. |
| `CREDIT_NOT_SPLIT` | Row | A combined credit field is present, or the credits object is absent. |
| `CREDIT_SPLIT_MISSING` | Row | vector_author or crosscheck_runner is missing. |
| `DISAGREEMENTS_NOT_ARRAY` | Row | disagreements is present but not an array. |
| `DISAGREEMENT_ENTRY_INVALID` | Row | A disagreement lacks case_id, both verifiers, published boolean, expected or observed. |
| `DISAGREEMENT_NOT_A_DIFFERENCE` | Row | expected and observed are equal after canonicalization. |
| `DISAGREEMENT_NOT_PUBLISHED` | Row | outcome divergence_observed carries no disagreement. |
| `DISAGREEMENT_UNPUBLISHED` | Row | A disagreement has published not true. |
| `DISAGREEMENT_VERIFIERS_NOT_DISTINCT` | Row | verifier_a and verifier_b are the same name. |
| `DIVERGENCE_ROW_LAYER_INVALID` | Row | Divergence evidence is not on offline_signature_integrity. |
| `DIVERGENCE_ROW_PROVES_STATE` | Row | A divergence row claims settled, delivered or accepted as proven. |
| `DOES_NOT_COVER_MISSING` | Row | does_not_cover is missing or empty. |
| `DOES_NOT_COVER_TOKEN_MISSING` | Row | does_not_cover omits a required token: native_var1, hosted_gate, independent_clock, delivery or acceptance. |
| `DUPLICATE_ROW_ID` | Row | Two rows share the same id. |
| `EVIDENCE_KIND_NATIVE_MISMATCH` | Row | native_var1_fixture is true but evidence_kind is not native_var1_fixture. |
| `GREEN_SUMMARY_OVER_FAILURE` | Row | summary is PASS while cases_failed is greater than zero. |
| `MANIFEST_COUNT_MISMATCH` | Row | The manifest entry count differs from pinned.tree_files. |
| `MANIFEST_DUPLICATE_PATH` | Row | Two manifest entries share the same path. |
| `MANIFEST_ENTRY_INVALID` | Row | A manifest entry lacks a path or a 64-hex sha256. |
| `MANIFEST_MISSING` | Row | pinned.manifest is absent or empty. |
| `MATCH_ROW_HAS_DISAGREEMENT` | Row | outcome is match but disagreements is not empty. |
| `NATIVE_KIND_FLAG_MISMATCH` | Row | evidence_kind is native_var1_fixture but native_var1_fixture is not true. |
| `NATIVE_LAYER_INVALID` | Row | A native VAR/1 row is not on offline_signature_integrity. |
| `NATIVE_VAR1_FLAG_INVALID` | Row | native_var1_fixture is not a boolean. |
| `NON_CORE_GUARD_NATIVE_VAR1_KIND` | Row | A non-CoreGuard participant offers evidence_kind native_var1_fixture. |
| `OUTCOME_INVALID` | Row | outcome is neither match nor divergence_observed. |
| `PACKET_EVIDENCE_KINDS_MISMATCH` | Packet | allowed_evidence_kinds differs from the pinned set. |
| `PACKET_LAYERS_MISMATCH` | Packet | allowed_layers differs from the pinned set. |
| `PACKET_NOT_OBJECT` | Packet | The packet is not an object. |
| `PACKET_RULES_MISSING` | Packet | The packet rules list is missing or empty. |
| `PACKET_RULE_CREDIT_SPLIT_MISSING` | Packet | The rules omit the vector_author/crosscheck_runner split. |
| `PACKET_RULE_DISAGREEMENTS_MISSING` | Packet | The rules omit disagreements published beside matches. |
| `PACKET_RULE_NATIVE_STATUS_MISSING` | Packet | The rules omit that native VAR/1 fixture status is reserved to CoreGuard. |
| `PACKET_RULE_RECORDED_EXIT_MISSING` | Packet | The rules omit the recorded non-zero exit rule. |
| `PACKET_RULE_STATE_SEPARATION_MISSING` | Packet | The rules omit that settled, delivered and accepted are separate states. |
| `PACKET_SOURCE_MISSING` | Packet | source_thread is missing or does not name comment 8095329132. |
| `PACKET_SPEC_MISMATCH` | Packet | spec is not CG-BOUNDARY-ROW-INTAKE/1. |
| `PACKET_STATE_KEYS_MISMATCH` | Packet | state_keys differs from settled, delivered and accepted. |
| `PACKET_STATUS_NOT_ILLUSTRATIVE` | Packet | status does not say the sample rows are illustrative. |
| `PARTICIPANT_CLAIMS_NATIVE_VAR1` | Row | A non-CoreGuard row sets native_var1_fixture true. |
| `PARTICIPANT_INVALID` | Row | participant is missing or empty. |
| `PIN_COMMIT_INVALID` | Row | pinned.commit is not 40 lowercase hex characters. |
| `PIN_FIELD_INVALID` | Row | pinned is not an object, or repo/path/tree_files/tree_sha256 is invalid. |
| `PROVEN_STATE_WITHOUT_EVIDENCE` | Row | A state is proven true without evidence_kind and evidence_ref. |
| `RAIL_LAYER_EVIDENCE_KIND_INVALID` | Row | A rail_settlement_observation row is not native_settlement_receipt_evidence. |
| `RECORDED_EXIT_NOT_RECORDED` | Row | A non-zero expected exit has summary other than RECORDED. |
| `RECORDED_EXIT_REASON_MISSING` | Row | A recorded non-zero exit or failed check has a blank reason. |
| `REPLAY_MISSING` | Row | replay is missing or empty. |
| `ROWS_NOT_ARRAY` | Input | The supplied rows value is not an array. |
| `ROW_EVIDENCE_KIND_INVALID` | Row | evidence_kind is not in the allowed set. |
| `ROW_FEEDS_MISMATCH` | Row | feeds is not three_way_boundary_tests. |
| `ROW_ID_MISSING` | Row | The row id is missing or empty. |
| `ROW_LAYER_INVALID` | Row | layer is not in the allowed set. |
| `ROW_NOT_OBJECT` | Row | A row entry is not an object. |
| `ROW_TREE_DIGEST_MISMATCH` | Row | tree_sha256 recomputed from manifest alone differs from the pinned value. |
| `SAMPLE_PARTICIPANT_NOT_ILLUSTRATIVE` | Packet | A sample row participant is not marked illustrative. |
| `SAMPLE_ROWS_MISSING` | Packet | sample_rows is absent or empty. |
| `SAMPLE_ROW_NOT_LABELLED` | Packet | A sample row does not carry sample true. |
| `SELF_TEST_SAMPLE_DIGEST_MISMATCH` | Self-test | The sample packet row's manifest digest differs from its pinned tree_sha256. |
| `SELF_TEST_SAMPLE_FILES_MISMATCH` | Self-test | The sample packet row's manifest count differs from its pinned tree_files. |
| `SELF_TEST_SAMPLE_MANIFEST_INVALID` | Self-test | A sample packet row has no valid manifest to recompute. |
| `SELF_TEST_SAMPLE_PACKET_INVALID` | Self-test | The sample packet could not be read or is not an object. |
| `SELF_TEST_SAMPLE_ROWS_MISSING` | Self-test | The sample packet carries no sample rows for the digest self-test. |
| `SETTLEMENT_ROW_LAYER_INVALID` | Row | A settlement receipt row is not on rail_settlement_observation. |
| `SETTLEMENT_ROW_PROVES_ACCEPTED` | Row | A settlement receipt row claims accepted is proven. |
| `SETTLEMENT_ROW_PROVES_DELIVERED` | Row | A settlement receipt row claims delivered is proven. |
| `SETTLEMENT_ROW_SETTLED_NOT_PROVEN` | Row | A settlement receipt row does not prove settled. |
| `STATES_MISSING` | Row | states is missing or not an object. |
| `STATE_MISSING` | Row | One of settled, delivered or accepted is missing from states. |
| `STATE_PROVEN_INVALID` | Row | states[key].proven is not a boolean. |
| `STATE_SEPARATION_MISSING` | Row | state_separation lacks the required sentence or the 'not read as proving' guard. |
| `STATE_UNKNOWN` | Row | states carries a key other than settled, delivered or accepted. |
| `UNPROVEN_STATE_HAS_EVIDENCE` | Row | A state is proven false but still carries evidence_kind or evidence_ref. |
<!-- ISSUE-CODES:END -->

## Boundary

Sample rows are illustrative and are not participant data. Intake gate only.
It does not verify a Hedera mirror record, run a participant
checker, clone a repository, recompute file hashes from a checkout, or endorse
any participant. A row passing this gate is a row whose shape and annotations
satisfy the stated rules. `VERIFIED != SAFE`; `PASS != SAFE`.
