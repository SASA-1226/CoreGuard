# Boundary row intake gate (v0.1) - January lane

**Packet:** `spec/boundary-row-intake-v0.1.json` (`CG-BOUNDARY-ROW-INTAKE/1`) - 10,113 bytes, sha256 `dbfee1406d7f20d1b1ba29857141228b7488ec8058246204f4248a3fb08cc1df`
**Checker:** `examples/three-way-boundary/row-intake.mjs`
**Tests:** `test/integrations/boundary-row-intake.test.mjs` (6)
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

`--rows` accepts a JSON array, or an object with `rows[]` or `sample_rows[]`.
Exit codes: 0 PASS, 1 named issues, 2 usage/read error. The JSON output carries
`counts`, per-row provenance (`proven_states`, `tree_sha256`, credits, checks,
disagreements) and the printed boundary.

## Boundary

Sample rows are illustrative and are not participant data. Intake gate only.
It does not verify a Hedera mirror record, run a participant
checker, clone a repository, recompute file hashes from a checkout, or endorse
any participant. A row passing this gate is a row whose shape and annotations
satisfy the stated rules. `VERIFIED != SAFE`; `PASS != SAFE`.
