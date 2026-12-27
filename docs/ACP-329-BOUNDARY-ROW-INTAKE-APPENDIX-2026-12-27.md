# ACP issue #329 - boundary row intake appendix and determinism self-test

**Target:** [agentic-commerce-protocol/agentic-commerce-protocol#329](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/329), DSHCorrectover and VoiceScapee replies on comment [8125145533](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/329#issuecomment-8125145533)
**Date:** 2026-12-27
**Status:** additive appendix, self-test and January rule tests over the frozen v0.1 intake packet
**Boundary:** intake only; no participant code is run, no mirror is called, no row is called true. `VERIFIED != SAFE`; `PASS != SAFE`.

## 1. What the thread asked for

DSHCorrectover ran the gate cold and confirmed the pinned sample packet
(`dbfee1406d7f20d1b1ba29857141228b7488ec8058246204f4248a3fb08cc1df`, 10,113
bytes) plus a 14-issue negative control. Two suggestions:

1. Publish the issue codes as a spec appendix so row authors pre-flight against
   shared names and reviewers cite a code instead of re-describing a failure.
2. Add a determinism self-test that recomputes the sample packet's
   `tree_sha256` from the manifest alone and asserts the pinned value on every
   run.

VoiceScapee landed both and named six January rows:
`boundary-intake-shape-not-truth`, `native-claim-refused`,
`settlement-proves-settled-only`, `credit-split`, `recorded-exit-never-pass`,
`disagreements-published-beside-matches`.

## 2. What changed

- **Appendix A vocabulary.** `examples/three-way-boundary/row-intake-codes.mjs`
  is the single source for **80 issue codes** with scope and one-line meaning:
  58 row, 16 packet, 1 input, 5 self-test. The frozen appendix packet is
  `spec/boundary-row-intake-issue-codes-v1.json` (`CG-BOUNDARY-ROW-INTAKE/1-A`),
  12,743 bytes, sha256
  `eb6b2b337ef2430a49f3b3bde824fc50089370ba03c76fb0df5faa71f45100bc`.
  The same table is printed into this appendix in `docs/BOUNDARY-ROW-INTAKE.md`.
  `node examples/three-way-boundary/row-intake.mjs --codes` prints it; add
  `--json` for the structured list.
- **Determinism self-test on every run.** `selfTestSamplePacket(packet)`
  recomputes `manifestDigest` for every sample row and asserts both
  `tree_sha256` and `tree_files` against the pinned values. The result prints
  on the text summary (`self-test: sample packet manifest-only tree_sha256
  PASS (2/2 rows matched pinned digest, recomputed from manifest alone)`) and
  in `self_test` in `--json`. It runs on default and `--rows` invocations. A
  mismatch fails with `SELF_TEST_SAMPLE_DIGEST_MISMATCH:<row>`,
  `SELF_TEST_SAMPLE_FILES_MISMATCH:<row>`, `SELF_TEST_SAMPLE_MANIFEST_INVALID:<row>`,
  `SELF_TEST_SAMPLE_ROWS_MISSING` or `SELF_TEST_SAMPLE_PACKET_INVALID`.
- **Frozen sample packet unchanged.** `spec/boundary-row-intake-v0.1.json`
  remains 10,113 bytes and sha256
  `dbfee1406d7f20d1b1ba29857141228b7488ec8058246204f4248a3fb08cc1df`. The two
  sample rows remain illustrative samples of the shape, not participant data.
- **January rows as tests.** `test/integrations/boundary-row-intake-january.test.mjs`
  carries one test per VoiceScapee January name, using only the illustrative
  sample rows:
  - `January: boundary-intake-shape-not-truth` - pass means shape and
    annotation only; the report carries counts and the digest self-test, no
    truth verdict field; the printed boundary keeps `VERIFIED != SAFE`.
  - `January: native-claim-refused` - `PARTICIPANT_CLAIMS_NATIVE_VAR1`,
    `NON_CORE_GUARD_NATIVE_VAR1_KIND`, `ANNOTATION_MISSING_NOT_NATIVE_VAR1`.
  - `January: settlement-proves-settled-only` -
    `SETTLEMENT_ROW_PROVES_DELIVERED`, `SETTLEMENT_ROW_PROVES_ACCEPTED`,
    `SETTLEMENT_ROW_SETTLED_NOT_PROVEN`, `UNPROVEN_STATE_HAS_EVIDENCE`.
  - `January: credit-split` - `CREDIT_NOT_SPLIT`, `CREDIT_SPLIT_MISSING`,
    `CREDIT_FIELD_MISSING`.
  - `January: recorded-exit-never-pass` - `RECORDED_EXIT_NOT_RECORDED`,
    `RECORDED_EXIT_REASON_MISSING`, `GREEN_SUMMARY_OVER_FAILURE`.
  - `January: disagreements-published-beside-matches` -
    `DISAGREEMENT_NOT_PUBLISHED`, `MATCH_ROW_HAS_DISAGREEMENT`,
    `DISAGREEMENT_UNPUBLISHED`.

## 3. Measured checks

- Default gate: `BOUNDARY-ROW-INTAKE: PASS`, exit 0, 2 sample rows across both
  layers, self-test 2/2 pinned digests matched from manifest alone.
- Appendix packet: 80 codes, 12,743 bytes, sha256
  `eb6b2b337ef2430a49f3b3bde824fc50089370ba03c76fb0df5faa71f45100bc`.
- Appendix completeness test extracts every emitted code from the gate source
  and fails if any code is uncatalogued or catalogued but not emitted; docs
  must carry every code and meaning.
- Focused suites: `boundary-row-intake.test.mjs` 6/6 plus
  `boundary-row-intake-january.test.mjs` 8/8 = **14/14**.
- Negative controls: tampered pinned digest, tampered file count, missing
  sample rows and invalid packet all fail by self-test code; January rules
  fail by the named issue codes listed above.

## 4. Files and reproduce

- Single source: `examples/three-way-boundary/row-intake-codes.mjs`
- Gate and self-test: `examples/three-way-boundary/row-intake.mjs`
- Frozen appendix packet: `spec/boundary-row-intake-issue-codes-v1.json`
- Appendix builder: `scripts/build-boundary-row-intake-codes.mjs`
- Docs appendix: `docs/BOUNDARY-ROW-INTAKE.md` (Appendix A)
- Tests: `test/integrations/boundary-row-intake-january.test.mjs`

```
node examples/three-way-boundary/row-intake.mjs
node examples/three-way-boundary/row-intake.mjs --json
node examples/three-way-boundary/row-intake.mjs --codes
node scripts/build-boundary-row-intake-codes.mjs
node --test test/integrations/boundary-row-intake.test.mjs test/integrations/boundary-row-intake-january.test.mjs
```

Offline only. A code names a shape or annotation failure, not a truth verdict.
`VERIFIED != SAFE`; `PASS != SAFE`.
