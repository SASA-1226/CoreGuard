/**
 * psl-timing-sidechannel.test.mjs — the exploratory timing artifact is real,
 * complete and bounded.
 *
 * The timing experiment is not run here (it is a measurement, not an
 * assertion). These tests pin the committed artifact to its method, raw
 * samples, honest verdict wording and claim ceiling: no side-channel
 * resistance claim, protocol RESEARCH, zkClaim NONE.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { SIGMA_PSL_CIRCUIT_VERSION } from "../../packages/zk-privacy/psl-policy-circuit.mjs";

const REPO = process.cwd();
const ARTIFACT = join(REPO, "research", "zk", "psl-timing-sidechannel.json");
const REQUIRED_CLASSES = [
  "valid_spend_mixed",
  "valid_spend_all_zero",
  "valid_spend_all_one",
  "invalid_challenge",
  "invalid_first_bit",
  "invalid_last_bit",
];

test("the timing artifact exists and its check command passes", () => {
  assert.equal(existsSync(ARTIFACT), true);
  const run = spawnSync(process.execPath, [join(REPO, "scripts", "zk-psl-timing-sidechannel.mjs"), "--check"], {
    cwd: REPO,
    encoding: "utf8",
  });
  assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
  assert.match(run.stdout, /artifact present/);
  assert.match(run.stdout, /side-channel resistance claim NONE/);
});

test("the artifact carries raw samples, an interleaved schedule and complete environment", () => {
  const artifact = JSON.parse(readFileSync(ARTIFACT, "utf8"));
  assert.equal(artifact.schema, "CG-ZK-1-TIMING-SIDECHANNEL/SIGMA-PSL/0.1");
  assert.equal(artifact.system, "SIGMA_PSL_MODP14");
  assert.equal(artifact.circuitVersion, SIGMA_PSL_CIRCUIT_VERSION);
  assert.equal(artifact.environment.circuitVersion, SIGMA_PSL_CIRCUIT_VERSION);
  assert.equal(artifact.protocolStatus, "RESEARCH");
  assert.equal(artifact.zkClaim, "NONE");
  assert.equal(artifact.selfReviewedOnly, true);
  assert.equal(artifact.sideChannelResistanceClaim, "NONE");
  assert.equal(artifact.thresholds.preRegistered, false);
  for (const field of ["hardware", "toolchain", "circuitVersion", "command"]) {
    assert.ok(artifact.environment[field], `environment.${field} is required`);
  }
  const n = artifact.method.samplesPerClass;
  assert.ok(Number.isInteger(n) && n >= 3);
  assert.equal(artifact.method.scheduleClasses.length, n * REQUIRED_CLASSES.length);
  for (const name of REQUIRED_CLASSES) {
    assert.equal(artifact.method.scheduleClasses.filter((x) => x === name).length, n);
    const row = artifact.classes[name];
    assert.ok(row, `missing class ${name}`);
    assert.equal(row.samplesMs.length, n);
    assert.ok(row.samplesMs.every((x) => Number.isFinite(x) && x >= 0));
    assert.equal(row.summary.n, n);
    assert.ok(row.summary.p95Ms >= row.summary.p50Ms);
    assert.equal(row.expected.accepted, name.startsWith("valid_"));
    assert.equal(row.expected.code, name.startsWith("valid_") ? "PROOF_VALID" : "PROOF_INVALID");
  }
  const sorted = [...artifact.classes.valid_spend_mixed.samplesMs].sort((a, b) => a - b);
  const p50 = sorted[Math.max(0, Math.ceil(0.5 * sorted.length) - 1)];
  assert.equal(artifact.classes.valid_spend_mixed.summary.p50Ms, p50);
});

test("the artifact keeps the timing claim inside RESEARCH and does not claim resistance", () => {
  const artifact = JSON.parse(readFileSync(ARTIFACT, "utf8"));
  assert.ok(artifact.boundaries.some((b) => /not claimed constant-time/i.test(b)));
  assert.ok(artifact.boundaries.some((b) => /no side-channel resistance proof/i.test(b)));
  assert.ok(artifact.boundaries.some((b) => /sample count is below/i.test(b)));
  assert.equal(artifact.comparisons.witness_zero_vs_one.pair[0], "valid_spend_all_zero");
  assert.equal(artifact.comparisons.failure_first_vs_last_bit.pair[1], "invalid_last_bit");
  assert.ok(["FAILURE_PATH_TIMING_DISTINGUISHABLE_EXPLORATORY", "NO_LARGE_FAILURE_PATH_TIMING_DIFFERENCE_OBSERVED_EXPLORATORY"].includes(artifact.finding));
  const expectedFinding = artifact.comparisons.failure_first_vs_last_bit.absoluteMedianDeltaMs > 100
    ? "FAILURE_PATH_TIMING_DISTINGUISHABLE_EXPLORATORY"
    : "NO_LARGE_FAILURE_PATH_TIMING_DIFFERENCE_OBSERVED_EXPLORATORY";
  assert.equal(artifact.finding, expectedFinding);
});
