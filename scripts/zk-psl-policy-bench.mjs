#!/usr/bin/env node
/**
 * zk-psl-policy-bench.mjs — measure the SIGMA_PSL_MODP14 backend honestly.
 *
 * It runs the real PSL policy prover and verifier `runs` times (default: the
 * pre-registered minimum of 30), records p50/p95 wall-clock time, the exact
 * serialized proof size, and the environment block the harness requires, then
 * judges the row against the pre-registered thresholds in
 * `research/zk/measurement-preregistration-v0.1.md` using the same `judgeRow`
 * the harness publishes. A REJECT result is reported, not hidden: the point of
 * pre-registering thresholds is that the measurement cannot move them.
 *
 * Scope: one statement (PRIVATE_SPENDING_LIMITS / spend <= limit with the
 * committed policy limit, receipt binding and 64-bit range/order), off-chain,
 * self-reviewed backend. No on-chain gas, no recursive aggregation.
 *
 * Usage:
 *   node scripts/zk-psl-policy-bench.mjs --write [--runs 30]
 *   node scripts/zk-psl-policy-bench.mjs --check
 */

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { cpus, totalmem, platform } from "node:os";
import { arch } from "node:process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  SIGMA_PSL_SYSTEM_ID,
  SIGMA_PSL_CIRCUIT_VERSION,
  SIGMA_PSL_CLAIM_PREDICATE,
  commitAmount,
  createPolicyDocument,
  createReceiptDocument,
  policyDigest,
  receiptDigest,
  proveSpendingPolicy,
  verifyPolicyProof,
} from "../packages/zk-privacy/psl-policy-circuit.mjs";
import { publicInputsDigestOf, sealEnvelope } from "../packages/zk-privacy/index.mjs";
import { PREREGISTERED_THRESHOLDS, judgeRow } from "./zk-measure-harness.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const OUT = join(REPO, "research", "zk", "psl-policy-measurements.json");

const SPEND = 918273555;
const LIMIT = 1876543213;
const SPEND_BLINDING = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";
const LIMIT_BLINDING = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";

/** Fixed policy, receipt, domain and envelope public-inputs digest for the run. */
export function benchFixture() {
  const spendCommitment = commitAmount(SPEND, SPEND_BLINDING).commitment;
  const limitCommitment = commitAmount(LIMIT, LIMIT_BLINDING).commitment;
  const policy = createPolicyDocument({
    policyVersion: "bench-v1",
    periodId: "2026-12",
    limitCommitment,
  });
  const receipt = createReceiptDocument({
    receiptId: "bench-receipt-1",
    policy,
    spendCommitment,
    chainId: 1116,
    networkDomain: "core-dao:mainnet",
  });
  const domain = Object.freeze({
    chainId: 1116,
    networkDomain: "core-dao:mainnet",
    protocolVersion: "CGEP/1",
    policyHash: policyDigest(policy),
    receiptCommitment: receiptDigest(receipt),
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
  });
  const envelope = sealEnvelope({
    proofFamily: "PRIVATE_SPENDING_LIMITS",
    privacyMode: "SELECTIVE_PRIVACY",
    proofSystemId: SIGMA_PSL_SYSTEM_ID,
    domain,
    publicInputs: {
      claim: SIGMA_PSL_CLAIM_PREDICATE,
      claimPredicate: SIGMA_PSL_CLAIM_PREDICATE,
      policyHash: domain.policyHash,
      receiptCommitment: domain.receiptCommitment,
      circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    },
  });
  if (envelope.publicInputsDigest !== publicInputsDigestOf(envelope.publicInputs)) {
    throw new Error("bench fixture public inputs digest drifted");
  }
  return Object.freeze({
    witness: Object.freeze({
      spend: SPEND,
      limit: LIMIT,
      spendBlinding: SPEND_BLINDING,
      limitBlinding: LIMIT_BLINDING,
      policy,
      receipt,
      domain,
      publicInputsDigest: envelope.publicInputsDigest,
    }),
    spendCommitment,
    limitCommitment,
  });
}

const percentile = (sorted, p) => {
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index];
};

/** Run the benchmark and return the measurement artifact (pure, no writes). */
export function measure({ runs = PREREGISTERED_THRESHOLDS.minMeasuredRuns, now = () => performance.now() } = {}) {
  const { witness } = benchFixture();
  // Warm-up: JIT and the fixed-base table are not part of a proof's cost.
  const warm = proveSpendingPolicy(witness);
  const warmResult = verifyPolicyProof(warm.proof, warm.publicInputs);
  if (!warmResult.accepted) throw new Error(`benchmark warm-up proof did not verify: ${warmResult.code}`);
  const proofBytes = Buffer.byteLength(JSON.stringify(warm.proof), "utf8");

  const proverMs = [];
  const verifierMs = [];
  for (let i = 0; i < runs; i += 1) {
    const t0 = now();
    const { proof, publicInputs } = proveSpendingPolicy(witness);
    const t1 = now();
    const result = verifyPolicyProof(proof, publicInputs);
    const t2 = now();
    if (!result.accepted) throw new Error(`benchmark produced a proof that did not verify: ${result.code}`);
    proverMs.push(t1 - t0);
    verifierMs.push(t2 - t1);
  }
  proverMs.sort((a, b) => a - b);
  verifierMs.sort((a, b) => a - b);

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
      proverMs: Number(percentile(proverMs, 50).toFixed(1)),
      verifierMs: Number(percentile(verifierMs, 50).toFixed(1)),
    },
    percentiles: {
      p50: Number(percentile(proverMs, 50).toFixed(1)),
      p95: Number(percentile(proverMs, 95).toFixed(1)),
    },
    proverPercentiles: {
      p50: Number(percentile(proverMs, 50).toFixed(1)),
      p95: Number(percentile(proverMs, 95).toFixed(1)),
    },
    verifierPercentiles: {
      p50: Number(percentile(verifierMs, 50).toFixed(1)),
      p95: Number(percentile(verifierMs, 95).toFixed(1)),
    },
    environment: {
      hardware: `${cpus()[0]?.model ?? "unknown CPU"} · ${(totalmem() / (1024 ** 3)).toFixed(1)} GiB RAM`,
      toolchain: `node ${process.version} · ${platform()} ${arch}`,
      circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
      command: `node scripts/zk-psl-policy-bench.mjs --write --runs ${runs}`,
      runs,
    },
  };
  const judged = judgeRow(row);
  return {
    schema: "CG-ZK-1-MEASUREMENTS/SIGMA-PSL/0.1",
    system: SIGMA_PSL_SYSTEM_ID,
    statement: "PRIVATE_SPENDING_LIMITS / spend-within-policy-limit (committed policy limit, in-circuit policy/receipt document commitments, 64-bit range and order over Pedersen commitments)",
    status: "MEASURED",
    protocolStatus: "RESEARCH",
    zkClaim: "NONE",
    selfReviewedOnly: true,
    thresholds: PREREGISTERED_THRESHOLDS,
    judged,
    boundaries: [
      "Off-chain measurement on one host; prover/verifier wall-clock time only.",
      "No on-chain gas or instruction measurement (no verifier contract exists).",
      "No timing side-channel resistance claim: an exploratory timing characterization is published separately in research/zk/psl-timing-sidechannel.json; the verifier is not claimed constant-time.",
      "No independent cryptographic review: the protocol stays RESEARCH and no claim above RESEARCH is allowed.",
      "Document binding is an in-circuit algebraic commitment scheme in MODP-14: policyHash and receiptCommitment are group commitments opened by Schnorr proofs inside the proof; no verifier-side SHA-256 hash of either document is computed. This is not a general SHA-in-circuit SNARK.",
    ],
    note: judged.verdict === "REJECT"
      ? "The measured proof size and/or verifier time exceeds the pre-registered thresholds. The row is published as REJECT; the thresholds are not changed after the fact."
      : "Every measured metric is inside the pre-registered thresholds for this one statement.",
    rowCount: 1,
    rows: [row],
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = process.argv.slice(2);
  const runsIndex = args.indexOf("--runs");
  const runs = runsIndex >= 0 ? Number(args[runsIndex + 1]) : PREREGISTERED_THRESHOLDS.minMeasuredRuns;
  if (args.includes("--check")) {
    if (!existsSync(OUT)) {
      process.stderr.write("ZK-PSL-BENCH: research/zk/psl-policy-measurements.json is missing — run --write\n");
      process.exit(1);
    }
    const committed = JSON.parse(readFileSync(OUT, "utf8"));
    const ok = committed.system === SIGMA_PSL_SYSTEM_ID && committed.rowCount === 1 && committed.rows?.length === 1
      && committed.judged?.verdict && committed.rows[0].environment?.runs >= PREREGISTERED_THRESHOLDS.minMeasuredRuns
      && Number.isFinite(committed.rows[0].metrics?.proofBytes);
    if (!ok) {
      process.stderr.write("ZK-PSL-BENCH: committed measurements are malformed\n");
      process.exit(1);
    }
    process.stdout.write(`ZK-PSL-BENCH: artifact present (verdict ${committed.judged.verdict}; proofBytes ${committed.rows[0].metrics.proofBytes}; runs ${committed.rows[0].environment.runs})\n`);
    process.exit(0);
  }
  if (!Number.isFinite(runs) || runs < PREREGISTERED_THRESHOLDS.minMeasuredRuns) {
    process.stderr.write(`ZK-PSL-BENCH: --runs must be at least the pre-registered minimum ${PREREGISTERED_THRESHOLDS.minMeasuredRuns}\n`);
    process.exit(2);
  }
  const artifact = measure({ runs });
  const text = `${JSON.stringify(artifact, null, 2)}\n`;
  if (args.includes("--write")) {
    writeFileSync(OUT, text);
    process.stdout.write(`ZK-PSL-BENCH: wrote research/zk/psl-policy-measurements.json (verdict ${artifact.judged.verdict}; proofBytes ${artifact.rows[0].metrics.proofBytes}; prover p50 ${artifact.rows[0].proverPercentiles.p50} ms; verifier p50 ${artifact.rows[0].verifierPercentiles.p50} ms; runs ${runs})\n`);
  } else {
    process.stdout.write(text);
  }
  process.exitCode = artifact.judged.verdict === "INCOMPLETE" || artifact.judged.verdict === "UNTRACEABLE" ? 1 : 0;
}
