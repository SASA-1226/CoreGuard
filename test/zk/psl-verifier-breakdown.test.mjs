/**
 * psl-verifier-breakdown.test.mjs — the verifier-cost breakdown stays honest.
 *
 * The breakdown is a measurement, not an assertion. This test checks the
 * committed artifact exists, carries the same pre-registered thresholds (no
 * new threshold), publishes its REJECT verdict, records its environment and
 * supports the documented next-system choice without claiming any system is
 * built.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import { PREREGISTERED_THRESHOLDS } from "../../scripts/zk-measure-harness.mjs";
import { SIGMA_PSL_CIRCUIT_VERSION, verifyPolicyProof } from "../../packages/zk-privacy/psl-policy-circuit.mjs";

const REPO = process.cwd();
const ARTIFACT = join(REPO, "research", "zk", "psl-verifier-breakdown.json");

test("the verifier breakdown artifact exists and its check command passes", () => {
  assert.equal(existsSync(ARTIFACT), true);
  const run = spawnSync(process.execPath, [join(REPO, "scripts", "zk-psl-verifier-breakdown.mjs"), "--check"], { cwd: REPO, encoding: "utf8" });
  assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
  assert.match(run.stdout, /artifact present/);
});

test("the breakdown carries the same pre-registered thresholds and publishes its REJECT verdict", () => {
  const artifact = JSON.parse(readFileSync(ARTIFACT, "utf8"));
  assert.deepEqual(artifact.thresholds, PREREGISTERED_THRESHOLDS);
  assert.equal(artifact.thresholdsSameAsPreregistration, true);
  assert.ok(["ACCEPT", "REJECT"].includes(artifact.judged.verdict));
  assert.equal(artifact.judged.verdict, "REJECT");
  assert.ok(artifact.judged.reasons.some((reason) => reason.includes("proofBytes")));
  assert.ok(artifact.judged.reasons.some((reason) => reason.includes("verifierMs")));
  assert.equal(artifact.judged.checks.find((check) => check.metric === "verifierMs").threshold, PREREGISTERED_THRESHOLDS.maxVerifierMs);
});

test("the breakdown is complete, internally consistent and sums to the verifier total", () => {
  const artifact = JSON.parse(readFileSync(ARTIFACT, "utf8"));
  assert.equal(artifact.system, "SIGMA_PSL_MODP14");
  assert.equal(artifact.circuitVersion, SIGMA_PSL_CIRCUIT_VERSION);
  assert.equal(artifact.status, "MEASURED");
  for (const field of ["hardware", "toolchain", "circuitVersion", "command", "runs"]) {
    assert.ok(artifact.environment[field], `environment.${field} is required`);
  }
  assert.ok(artifact.environment.runs >= PREREGISTERED_THRESHOLDS.minMeasuredRuns);
  assert.equal(artifact.samples.totalMs.length, artifact.environment.runs);
  assert.ok(artifact.fixedBaseCalls > 0);
  assert.equal(
    artifact.fixedBaseCalls,
    artifact.categories.fixed_base_h.calls + artifact.categories.fixed_base_g.calls,
  );
  const counts = Object.values(artifact.categories).reduce((sum, item) => sum + item.calls, 0);
  assert.equal(counts, artifact.totalModPowCalls);
  assert.ok(artifact.verifierMs.p95 >= artifact.verifierMs.p50);
  assert.ok(artifact.other.p50 >= 0);
  assert.equal(artifact.dominantCategory, "fixed_base_h");
  assert.ok(artifact.fixedBaseShareOfVerifierP50Pct > 50);
  const modPowP50 = Object.values(artifact.categories).reduce((sum, item) => sum + item.p50, 0);
  assert.ok(artifact.fixedBaseP50Ms > 0);
  assert.ok(artifact.fixedBaseP50Ms <= modPowP50);
  assert.ok(artifact.fixedBaseP50Ms + artifact.other.p50 <= artifact.verifierMs.p50 + 1);
});

test("the breakdown keeps the claim boundary and names the next-system choice as NOT_BUILT", () => {
  const artifact = JSON.parse(readFileSync(ARTIFACT, "utf8"));
  assert.equal(artifact.protocolStatus, "RESEARCH");
  assert.equal(artifact.zkClaim, "NONE");
  assert.equal(artifact.selfReviewedOnly, true);
  assert.equal(artifact.nextSystemChoice.primary, "PLONK_HALO2");
  assert.equal(artifact.nextSystemChoice.comparator, "GROTH16");
  assert.equal(artifact.nextSystemChoice.implementationStatus, "NOT_BUILT");
  assert.equal(artifact.nextSystemChoice.decisionRef, "DEC-ZK-035");
  assert.ok(artifact.boundaries.some((b) => /independent cryptographic review/i.test(b)));
  assert.ok(artifact.boundaries.some((b) => /no new threshold/i.test(b)));
});

test("the profiler hook is inert for normal callers and records only when requested", () => {
  const sample = JSON.parse(readFileSync(join(REPO, "fixtures", "zk", "psl-parity.json"), "utf8"));
  assert.equal(verifyPolicyProof(sample.proof, sample.publicInputs).accepted, true);
  const profile = [];
  const result = verifyPolicyProof(sample.proof, sample.publicInputs, undefined, { profile });
  assert.equal(result.accepted, true);
  assert.ok(Array.isArray(profile));
  assert.ok(profile.length > 0);
  for (const entry of profile) {
    assert.ok(["fixed_base_h", "fixed_base_g", "variable_base", "modular_inverse"].includes(entry.category));
    assert.ok(Number.isFinite(entry.ms) && entry.ms >= 0);
  }
});
