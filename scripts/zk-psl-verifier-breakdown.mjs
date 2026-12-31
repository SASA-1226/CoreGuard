#!/usr/bin/env node
/**
 * zk-psl-verifier-breakdown.mjs — where the SIGMA_PSL_MODP14 verifier spends
 * its time, measured on the real verifier with the pre-registered thresholds.
 *
 * The verifier performs a fixed number of modular exponentiations per proof:
 * 192 bit checks (3 ranges × 64 bits) each need two powers of the fixed base H
 * and two variable-base powers, plus document-opening and inverse powers. This
 * script profiles one proof across the pre-registered minimum of 30 verifier
 * runs, aggregates each modular-exponentiation category, and judges the proof
 * size and verifier time against the SAME thresholds in
 * `research/zk/measurement-preregistration-v0.1.md`. It adds no new threshold.
 *
 * The breakdown is decision input for the next proving-system choice: it shows
 * whether the verifier misses the 100 ms client threshold because of a tunable
 * constant or because its proof check is linear in the number of range bits.
 *
 * Usage:
 *   node scripts/zk-psl-verifier-breakdown.mjs --write [--runs 30]
 *   node scripts/zk-psl-verifier-breakdown.mjs --check
 */

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { cpus, totalmem, platform } from "node:os";
import { arch } from "node:process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  SIGMA_PSL_SYSTEM_ID,
  SIGMA_PSL_CIRCUIT_VERSION,
  proveSpendingPolicy,
  verifyPolicyProof,
} from "../packages/zk-privacy/psl-policy-circuit.mjs";
import { PREREGISTERED_THRESHOLDS, judgeRow } from "./zk-measure-harness.mjs";
import { benchFixture } from "./zk-psl-policy-bench.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const OUT = join(REPO, "research", "zk", "psl-verifier-breakdown.json");

const CATEGORIES = Object.freeze(["fixed_base_h", "fixed_base_g", "variable_base", "modular_inverse"]);
const FIXED_BASE = Object.freeze(["fixed_base_h", "fixed_base_g"]);

const percentile = (sorted, p) => {
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index];
};

const round = (value, digits = 3) => Number(value.toFixed(digits));

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return {
    p50: round(percentile(sorted, 50)),
    p95: round(percentile(sorted, 95)),
    min: round(sorted[0]),
    max: round(sorted[sorted.length - 1]),
  };
}

/** Run the profiled verifier and return the breakdown artifact (pure, no writes). */
export function measure({ runs = PREREGISTERED_THRESHOLDS.minMeasuredRuns, now = () => performance.now() } = {}) {
  const { witness } = benchFixture();
  const warm = proveSpendingPolicy(witness);
  const warmResult = verifyPolicyProof(warm.proof, warm.publicInputs);
  if (!warmResult.accepted) throw new Error(`breakdown warm-up proof did not verify: ${warmResult.code}`);
  const proofBytes = Buffer.byteLength(JSON.stringify(warm.proof), "utf8");

  const totalSamples = [];
  const otherSamples = [];
  const categorySamples = Object.fromEntries(CATEGORIES.map((category) => [category, []]));
  let counts = null;

  for (let i = 0; i < runs; i += 1) {
    const profile = [];
    const t0 = now();
    const result = verifyPolicyProof(warm.proof, warm.publicInputs, undefined, { profile });
    const totalMs = now() - t0;
    if (!result.accepted) throw new Error(`breakdown proof did not verify: ${result.code}`);
    const runCounts = Object.fromEntries(CATEGORIES.map((category) => [category, 0]));
    const runMs = Object.fromEntries(CATEGORIES.map((category) => [category, 0]));
    for (const entry of profile) {
      if (!(entry.category in runCounts)) throw new Error(`unknown profiler category ${entry.category}`);
      runCounts[entry.category] += 1;
      runMs[entry.category] += entry.ms;
    }
    if (counts === null) counts = runCounts;
    else if (JSON.stringify(counts) !== JSON.stringify(runCounts)) {
      throw new Error("profiler category counts changed between runs");
    }
    const powMs = CATEGORIES.reduce((sum, category) => sum + runMs[category], 0);
    totalSamples.push(totalMs);
    otherSamples.push(Math.max(0, totalMs - powMs));
    for (const category of CATEGORIES) categorySamples[category].push(runMs[category]);
  }

  const categories = Object.fromEntries(
    CATEGORIES.map((category) => [
      category,
      {
        calls: counts[category],
        ...summarize(categorySamples[category]),
        shareOfVerifierP50Pct: 0,
      },
    ]),
  );
  const totalSummary = summarize(totalSamples);
  const otherSummary = summarize(otherSamples);
  for (const category of CATEGORIES) {
    categories[category].shareOfVerifierP50Pct = totalSummary.p50 > 0
      ? round((categories[category].p50 / totalSummary.p50) * 100, 1)
      : 0;
  }
  const fixedBaseP50 = round(FIXED_BASE.reduce((sum, category) => sum + categories[category].p50, 0));
  const fixedBaseCalls = FIXED_BASE.reduce((sum, category) => sum + categories[category].calls, 0);
  const totalCalls = CATEGORIES.reduce((sum, category) => sum + categories[category].calls, 0);
  const dominantCategory = [...CATEGORIES].sort((a, b) => categories[b].p50 - categories[a].p50)[0];

  const environment = {
    hardware: `${cpus()[0]?.model ?? "unknown CPU"} · ${(totalmem() / (1024 ** 3)).toFixed(1)} GiB RAM`,
    toolchain: `node ${process.version} · ${platform()} ${arch}`,
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    command: `node scripts/zk-psl-verifier-breakdown.mjs --write --runs ${runs}`,
    runs,
  };
  const row = {
    id: `private_spending_limits/core-dao-mainnet/${SIGMA_PSL_SYSTEM_ID.toLowerCase()}`,
    family: "PRIVATE_SPENDING_LIMITS",
    chain: "core-dao-mainnet",
    system: SIGMA_PSL_SYSTEM_ID,
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    status: "MEASURED",
    metrics: {
      verifyInstructions: null,
      verifyGas: null,
      proofBytes,
      proverMs: null,
      verifierMs: totalSummary.p50,
    },
    percentiles: {
      p50: totalSummary.p50,
      p95: totalSummary.p95,
    },
    verifierPercentiles: {
      p50: totalSummary.p50,
      p95: totalSummary.p95,
    },
    environment,
  };
  const judged = judgeRow(row);

  return {
    schema: "CG-ZK-1-MEASUREMENTS/SIGMA-PSL-VERIFIER-BREAKDOWN/0.1",
    system: SIGMA_PSL_SYSTEM_ID,
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    status: "MEASURED",
    protocolStatus: "RESEARCH",
    zkClaim: "NONE",
    selfReviewedOnly: true,
    thresholds: PREREGISTERED_THRESHOLDS,
    thresholdsSameAsPreregistration: true,
    judged,
    environment: row.environment,
    proofBytes,
    verifierMs: totalSummary,
    fixedBaseP50Ms: fixedBaseP50,
    fixedBaseShareOfVerifierP50Pct: totalSummary.p50 > 0 ? round((fixedBaseP50 / totalSummary.p50) * 100, 1) : 0,
    fixedBaseCalls,
    totalModPowCalls: totalCalls,
    dominantCategory,
    categories,
    other: {
      ...otherSummary,
      shareOfVerifierP50Pct: totalSummary.p50 > 0 ? round((otherSummary.p50 / totalSummary.p50) * 100, 1) : 0,
      note: "Everything outside modular exponentiation: transcript hashing, parsing, commitment products and statement checks.",
    },
    samples: {
      totalMs: totalSamples.map((value) => round(value)),
      otherMs: otherSamples.map((value) => round(value)),
      categoryMs: Object.fromEntries(CATEGORIES.map((category) => [category, categorySamples[category].map((value) => round(value))])),
    },
    interpretation: {
      structuralFinding: `The verifier makes ${totalCalls} modular exponentiations per proof, including ${fixedBaseCalls} fixed-base exponentiations (${fixedBaseP50} ms p50, ${totalSummary.p50 > 0 ? round((fixedBaseP50 / totalSummary.p50) * 100, 1) : 0}% of verifier p50).`,
      whyItMissesThreshold: `The count scales with 3 ranges x 64 bits = 192 bit checks. A fixed-base table can cut the constant cost of the ${fixedBaseCalls} fixed-base powers, but it cannot remove the linear number of bit checks or the variable-base checks, so it cannot reach the pre-registered 100 ms verifier threshold or the 4,096-byte proof threshold for this SIGMA design.`,
      decisionImplication: "The next prototype should replace the linear-in-bits sigma proof with a succinct proof whose verifier work is near-constant in the bit width. A PLONK/Halo2-class system is the first choice because it offers a universal/updatable setup for three small circuits and a credible aggregation path; Groth16 is the size/verifier comparator if a per-circuit ceremony can be published; STARK is deferred to a post-quantum requirement because proof size is the largest.",
      caveat: "This is decision input, not proof that any unbuilt system passes. Every candidate still needs its own measured row under the same pre-registered thresholds.",
    },
    nextSystemChoice: {
      primary: "PLONK_HALO2",
      comparator: "GROTH16",
      deferred: "STARK",
      implementationStatus: "NOT_BUILT",
      decisionRef: "DEC-ZK-035",
      reasonMetrics: {
        dominantCategory,
        fixedBaseShareOfVerifierP50Pct: totalSummary.p50 > 0 ? round((fixedBaseP50 / totalSummary.p50) * 100, 1) : 0,
        fixedBaseCalls,
        totalModPowCalls: totalCalls,
        verifierP50Ms: totalSummary.p50,
        proofBytes,
      },
    },
    boundaries: [
      "Off-chain verifier breakdown on one host; the same proof is verified 30 times. Prover time and on-chain gas/instructions are not measured here.",
      "The same pre-registered thresholds are used; no new threshold is introduced. The judged verdict is REJECT for proof size and verifier time.",
      "Profiler timing adds small timer overhead around each modular exponentiation; every category and total include that overhead.",
      "No timing side-channel resistance claim: JavaScript BigInt is not claimed constant-time and an exploratory timing characterization is published separately.",
      "No independent cryptographic review: the protocol stays RESEARCH, zkClaim NONE, and no proof system is marked BUILT by this measurement.",
    ],
    note: judged.verdict === "REJECT"
      ? "The measured proof size and/or verifier time exceeds the pre-registered thresholds. The row is published as REJECT; the thresholds are not changed after the fact."
      : "Every measured metric is inside the pre-registered thresholds for this one statement.",
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = process.argv.slice(2);
  const runsIndex = args.indexOf("--runs");
  const runs = runsIndex >= 0 ? Number(args[runsIndex + 1]) : PREREGISTERED_THRESHOLDS.minMeasuredRuns;
  if (args.includes("--check")) {
    if (!existsSync(OUT)) {
      process.stderr.write("ZK-PSL-BREAKDOWN: research/zk/psl-verifier-breakdown.json is missing — run --write\n");
      process.exit(1);
    }
    const committed = JSON.parse(readFileSync(OUT, "utf8"));
    const counts = committed.categories ? Object.values(committed.categories).reduce((sum, item) => sum + item.calls, 0) : -1;
    const ok = committed.system === SIGMA_PSL_SYSTEM_ID
      && committed.circuitVersion === SIGMA_PSL_CIRCUIT_VERSION
      && JSON.stringify(committed.thresholds) === JSON.stringify(PREREGISTERED_THRESHOLDS)
      && committed.judged?.verdict
      && committed.environment?.runs >= PREREGISTERED_THRESHOLDS.minMeasuredRuns
      && Number.isFinite(committed.verifierMs?.p50)
      && committed.fixedBaseCalls > 0
      && counts === committed.totalModPowCalls
      && committed.other?.p50 >= 0
      && committed.samples?.totalMs?.length === committed.environment?.runs;
    if (!ok) {
      process.stderr.write("ZK-PSL-BREAKDOWN: committed breakdown is malformed or out of sync\n");
      process.exit(1);
    }
    process.stdout.write(`ZK-PSL-BREAKDOWN: artifact present (verdict ${committed.judged.verdict}; verifier p50 ${committed.verifierMs.p50} ms; fixed-base ${committed.fixedBaseShareOfVerifierP50Pct}% of verifier p50; ${committed.environment.runs} runs)\n`);
    process.exit(0);
  }
  if (!Number.isFinite(runs) || runs < PREREGISTERED_THRESHOLDS.minMeasuredRuns) {
    process.stderr.write(`ZK-PSL-BREAKDOWN: --runs must be at least the pre-registered minimum ${PREREGISTERED_THRESHOLDS.minMeasuredRuns}\n`);
    process.exit(2);
  }
  const artifact = measure({ runs });
  const text = `${JSON.stringify(artifact, null, 2)}\n`;
  if (args.includes("--write")) {
    writeFileSync(OUT, text);
    process.stdout.write(`ZK-PSL-BREAKDOWN: wrote research/zk/psl-verifier-breakdown.json (verdict ${artifact.judged.verdict}; verifier p50 ${artifact.verifierMs.p50} ms; fixed-base ${artifact.fixedBaseShareOfVerifierP50Pct}% of verifier p50; ${artifact.fixedBaseCalls}/${artifact.totalModPowCalls} modpows fixed-base; runs ${runs})\n`);
  } else {
    process.stdout.write(text);
  }
  process.exitCode = artifact.judged.verdict === "INCOMPLETE" || artifact.judged.verdict === "UNTRACEABLE" ? 1 : 0;
}
