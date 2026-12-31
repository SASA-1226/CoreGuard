#!/usr/bin/env node
/**
 * zk-psl-timing-sidechannel.mjs — exploratory timing side-channel
 * characterization for the SIGMA_PSL_MODP14 verifier.
 *
 * This is a diagnostic experiment, not a pass/fail security test. No
 * side-channel acceptance threshold was pre-registered, the sample count is
 * deliberately small so it can run on one host, and JavaScript BigInt is not
 * claimed constant-time. The artifact records what was measured and keeps the
 * protocol at RESEARCH with zkClaim NONE.
 *
 * Classes:
 *   - valid_spend_mixed:        committed parity fixture (spend 918273555, limit 1876543213)
 *   - valid_spend_all_zero:     spend 0, limit 2^64-1 (spend bits all 0, difference all 1)
 *   - valid_spend_all_one:      spend 2^64-1, limit 2^64-1 (spend bits all 1, difference all 0)
 *   - invalid_challenge:        public challenge changed; early refusal
 *   - invalid_first_bit:        last response of spendAmount bit 0 changed; early bit refusal
 *   - invalid_last_bit:         last response of difference bit 63 changed; late bit refusal
 *
 * Sampling is interleaved in a fixed rotated schedule to spread drift across
 * classes. Raw timings are published; no witness values are added to the
 * artifact.
 *
 * Usage:
 *   node scripts/zk-psl-timing-sidechannel.mjs --write [--samples 5]
 *   node scripts/zk-psl-timing-sidechannel.mjs --check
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

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const OUT = join(REPO, "research", "zk", "psl-timing-sidechannel.json");
const PARITY_JSON = join(REPO, "fixtures", "zk", "psl-parity.json");

const MAX64 = (1n << 64n) - 1n;
const BLINDING_SPEND = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";
const BLINDING_LIMIT = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";

function flipLastHex(hex) {
  const last = hex[hex.length - 1];
  return hex.slice(0, -1) + (last === "0" ? "1" : "0");
}

function buildWitness({ spend, limit, policyVersion, receiptId }) {
  const spendCommitment = commitAmount(spend, BLINDING_SPEND).commitment;
  const limitCommitment = commitAmount(limit, BLINDING_LIMIT).commitment;
  const policy = createPolicyDocument({ policyVersion, periodId: "2026-12", limitCommitment });
  const receipt = createReceiptDocument({
    receiptId,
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
    throw new Error("timing fixture public inputs digest drifted");
  }
  return {
    spend,
    limit,
    spendBlinding: BLINDING_SPEND,
    limitBlinding: BLINDING_LIMIT,
    policy,
    receipt,
    domain,
    publicInputsDigest: envelope.publicInputsDigest,
  };
}

function buildInvalidClasses(baseline) {
  const clone = () => JSON.parse(JSON.stringify(baseline.proof));
  const challenge = clone();
  challenge.challenge = flipLastHex(challenge.challenge);

  const firstBit = clone();
  firstBit.ranges.spendAmount.bits[0].z0 = flipLastHex(firstBit.ranges.spendAmount.bits[0].z0);

  const lastBit = clone();
  lastBit.ranges.difference.bits[63].z0 = flipLastHex(lastBit.ranges.difference.bits[63].z0);

  return {
    invalid_challenge: { proof: challenge, publicInputs: baseline.publicInputs },
    invalid_first_bit: { proof: firstBit, publicInputs: baseline.publicInputs },
    invalid_last_bit: { proof: lastBit, publicInputs: baseline.publicInputs },
  };
}

function buildClasses() {
  const baseline = JSON.parse(readFileSync(PARITY_JSON, "utf8"));
  const zero = buildWitness({ spend: 0n, limit: MAX64, policyVersion: "timing-v1-zero", receiptId: "timing-receipt-zero" });
  const one = buildWitness({ spend: MAX64, limit: MAX64, policyVersion: "timing-v1-one", receiptId: "timing-receipt-one" });
  const zeroProof = proveSpendingPolicy(zero);
  const oneProof = proveSpendingPolicy(one);
  const invalid = buildInvalidClasses(baseline);
  return {
    valid_spend_mixed: {
      proof: baseline.proof,
      publicInputs: baseline.publicInputs,
      expectAccepted: true,
      expectCode: "PROOF_VALID",
      source: "fixtures/zk/psl-parity.json",
      witnessClass: "spend=918273555, limit=1876543213 (committed parity fixture)",
    },
    valid_spend_all_zero: {
      proof: zeroProof.proof,
      publicInputs: zeroProof.publicInputs,
      expectAccepted: true,
      expectCode: "PROOF_VALID",
      source: "generated: spend=0, limit=2^64-1",
      witnessClass: "spend=0, limit=2^64-1 (spend bits all 0, difference all 1)",
    },
    valid_spend_all_one: {
      proof: oneProof.proof,
      publicInputs: oneProof.publicInputs,
      expectAccepted: true,
      expectCode: "PROOF_VALID",
      source: "generated: spend=2^64-1, limit=2^64-1",
      witnessClass: "spend=2^64-1, limit=2^64-1 (spend bits all 1, difference all 0)",
    },
    invalid_challenge: {
      ...invalid.invalid_challenge,
      expectAccepted: false,
      expectCode: "PROOF_INVALID",
      source: "mutated baseline: challenge last hex digit flipped",
      witnessClass: "public proof mutation (early refusal path)",
    },
    invalid_first_bit: {
      ...invalid.invalid_first_bit,
      expectAccepted: false,
      expectCode: "PROOF_INVALID",
      source: "mutated baseline: spendAmount bits[0].z0 last hex digit flipped",
      witnessClass: "public proof mutation (first bit refusal path)",
    },
    invalid_last_bit: {
      ...invalid.invalid_last_bit,
      expectAccepted: false,
      expectCode: "PROOF_INVALID",
      source: "mutated baseline: difference bits[63].z0 last hex digit flipped",
      witnessClass: "public proof mutation (last bit refusal path)",
    },
  };
}

const round1 = (x) => Number(x.toFixed(3));
const percentile = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, x) => acc + x, 0);
  return {
    n: sorted.length,
    minMs: round1(sorted[0]),
    p50Ms: round1(percentile(sorted, 50)),
    p95Ms: round1(percentile(sorted, 95)),
    maxMs: round1(sorted[sorted.length - 1]),
    meanMs: round1(sum / sorted.length),
  };
}

/** Run the experiment and return the artifact (pure measurement, no writes). */
export function measureTimingSidechannel({ samplesPerClass = 5, now = () => performance.now() } = {}) {
  if (!Number.isInteger(samplesPerClass) || samplesPerClass < 3) {
    throw new Error("samplesPerClass must be an integer >= 3");
  }
  const classes = buildClasses();
  const names = Object.keys(classes);

  // One untimed warm-up on the baseline so JIT compilation is not counted.
  const warm = verifyPolicyProof(classes.valid_spend_mixed.proof, classes.valid_spend_mixed.publicInputs);
  if (!warm.accepted) throw new Error(`timing warm-up failed: ${warm.code}`);

  const schedule = [];
  for (let round = 0; round < samplesPerClass; round += 1) {
    for (let i = 0; i < names.length; i += 1) {
      schedule.push(names[(i + round) % names.length]);
    }
  }

  const raw = Object.fromEntries(names.map((name) => [name, []]));
  for (const name of schedule) {
    const item = classes[name];
    const t0 = now();
    const result = verifyPolicyProof(item.proof, item.publicInputs);
    const elapsed = now() - t0;
    if (result.accepted !== item.expectAccepted || result.code !== item.expectCode) {
      throw new Error(`${name} produced ${result.accepted}/${result.code}, expected ${item.expectAccepted}/${item.expectCode}`);
    }
    raw[name].push(round1(elapsed));
  }

  const classResults = {};
  for (const name of names) {
    const item = classes[name];
    classResults[name] = {
      source: item.source,
      witnessClass: item.witnessClass,
      expected: { accepted: item.expectAccepted, code: item.expectCode },
      samplesMs: raw[name],
      summary: summarize(raw[name]),
    };
  }

  const median = (name) => classResults[name].summary.p50Ms;
  const compare = (a, b) => {
    const delta = round1(median(b) - median(a));
    const abs = Math.abs(delta);
    const overlap = !(classResults[a].summary.maxMs < classResults[b].summary.minMs || classResults[b].summary.maxMs < classResults[a].summary.minMs);
    return {
      pair: [a, b],
      medianAms: median(a),
      medianBms: median(b),
      medianDeltaMs: delta,
      absoluteMedianDeltaMs: abs,
      observedRangeOverlap: overlap,
    };
  };

  const comparisons = {
    witness_zero_vs_one: compare("valid_spend_all_zero", "valid_spend_all_one"),
    witness_mixed_vs_zero: compare("valid_spend_mixed", "valid_spend_all_zero"),
    witness_mixed_vs_one: compare("valid_spend_mixed", "valid_spend_all_one"),
    failure_challenge_vs_first_bit: compare("invalid_challenge", "invalid_first_bit"),
    failure_first_vs_last_bit: compare("invalid_first_bit", "invalid_last_bit"),
    failure_challenge_vs_last_bit: compare("invalid_challenge", "invalid_last_bit"),
  };

  const failureSeparated = comparisons.failure_first_vs_last_bit.absoluteMedianDeltaMs > 100;
  const witnessMediansDiffer = Math.max(
    comparisons.witness_zero_vs_one.absoluteMedianDeltaMs,
    comparisons.witness_mixed_vs_zero.absoluteMedianDeltaMs,
    comparisons.witness_mixed_vs_one.absoluteMedianDeltaMs,
  ) > 100;

  return {
    schema: "CG-ZK-1-TIMING-SIDECHANNEL/SIGMA-PSL/0.1",
    system: SIGMA_PSL_SYSTEM_ID,
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    protocolStatus: "RESEARCH",
    zkClaim: "NONE",
    selfReviewedOnly: true,
    sideChannelResistanceClaim: "NONE",
    purpose: "Exploratory timing characterization of the SIGMA_PSL_MODP14 verifier on one host; not a side-channel resistance proof or a pass/fail certification.",
    thresholds: {
      preRegistered: false,
      note: "No acceptance threshold was pre-registered for side-channel resistance. The pre-registered benchmark thresholds cover proof size, prover/verifier wall time and gas, not timing leakage.",
    },
    method: {
      timer: "performance.now() (host wall clock)",
      warmup: "one untimed verifyPolicyProof on valid_spend_mixed",
      samplesPerClass,
      schedule: "fixed interleaved schedule rotated by round; see schedule array",
      scheduleClasses: schedule,
      witnessValuesInArtifact: false,
    },
    environment: {
      hardware: `${cpus()[0]?.model ?? "unknown CPU"} · ${(totalmem() / (1024 ** 3)).toFixed(1)} GiB RAM`,
      toolchain: `node ${process.version} · ${platform()} ${arch}`,
      circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
      command: `node scripts/zk-psl-timing-sidechannel.mjs --write --samples ${samplesPerClass}`,
    },
    classes: classResults,
    comparisons,
    observations: {
      failurePathTimingSeparated: failureSeparated,
      witnessClassMediansDifferByOver100ms: witnessMediansDiffer,
      sampleCountMeetsBenchmarkMinimum30: samplesPerClass >= 30,
    },
    finding: failureSeparated
      ? "FAILURE_PATH_TIMING_DISTINGUISHABLE_EXPLORATORY"
      : "NO_LARGE_FAILURE_PATH_TIMING_DIFFERENCE_OBSERVED_EXPLORATORY",
    boundaries: [
      "Exploratory offline timing characterization on one host; no network, no chain and no deployed service is involved.",
      "The verifier is JavaScript/BigInt and is not claimed constant-time. Failure-path timing differs by construction: early refusal paths return before all bit proofs are checked.",
      "The witness-class sample count is below the pre-registered 30-run benchmark minimum and no side-channel threshold was pre-registered; differences are not a side-channel attack or a security pass.",
      "No jitter budget, no side-channel resistance proof and no independent review exist. Protocol status stays RESEARCH, zkClaim stays NONE, GAP-TIMING stays PARTIAL and GAP-REVIEW stays OPEN.",
    ],
    note: "Publish the measurement, not a security promise: timing data here is diagnostic and cannot certify side-channel resistance.",
  };
}

export function checkTimingSidechannel() {
  if (!existsSync(OUT)) return { ok: false, code: "ARTIFACT_MISSING" };
  let artifact;
  try {
    artifact = JSON.parse(readFileSync(OUT, "utf8"));
  } catch (error) {
    return { ok: false, code: "ARTIFACT_MALFORMED", reason: error.message };
  }
  const requiredClasses = [
    "valid_spend_mixed",
    "valid_spend_all_zero",
    "valid_spend_all_one",
    "invalid_challenge",
    "invalid_first_bit",
    "invalid_last_bit",
  ];
  const ok =
    artifact.schema === "CG-ZK-1-TIMING-SIDECHANNEL/SIGMA-PSL/0.1" &&
    artifact.system === SIGMA_PSL_SYSTEM_ID &&
    artifact.protocolStatus === "RESEARCH" &&
    artifact.zkClaim === "NONE" &&
    artifact.sideChannelResistanceClaim === "NONE" &&
    artifact.selfReviewedOnly === true &&
    artifact.thresholds?.preRegistered === false &&
    artifact.environment?.command &&
    artifact.environment?.toolchain &&
    artifact.environment?.hardware &&
    artifact.method?.samplesPerClass >= 3 &&
    Array.isArray(artifact.method?.scheduleClasses) &&
    artifact.method.scheduleClasses.length === artifact.method.samplesPerClass * requiredClasses.length &&
    requiredClasses.every((name) => {
      const c = artifact.classes?.[name];
      return c && Array.isArray(c.samplesMs) && c.samplesMs.length === artifact.method.samplesPerClass
        && c.samplesMs.every((x) => Number.isFinite(x) && x >= 0)
        && Number.isFinite(c.summary?.p50Ms) && Number.isFinite(c.summary?.p95Ms);
    }) &&
    artifact.comparisons?.witness_zero_vs_one &&
    artifact.comparisons?.failure_first_vs_last_bit &&
    Array.isArray(artifact.boundaries) && artifact.boundaries.length >= 3 &&
    artifact.boundaries.some((b) => /not claimed constant-time/i.test(b));
  if (!ok) return { ok: false, code: "ARTIFACT_INVALID" };
  return {
    ok: true,
    code: "ARTIFACT_VALID",
    finding: artifact.finding,
    samplesPerClass: artifact.method.samplesPerClass,
    failureFirstP50Ms: artifact.classes.invalid_first_bit.summary.p50Ms,
    failureLastP50Ms: artifact.classes.invalid_last_bit.summary.p50Ms,
    zeroSpendP50Ms: artifact.classes.valid_spend_all_zero.summary.p50Ms,
    oneSpendP50Ms: artifact.classes.valid_spend_all_one.summary.p50Ms,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes("--check")) {
    const result = checkTimingSidechannel();
    if (!result.ok) {
      process.stderr.write(`ZK-PSL-TIMING: FAIL ${result.code}${result.reason ? `: ${result.reason}` : ""}\n`);
      process.exitCode = 1;
    } else {
      process.stdout.write(
        `ZK-PSL-TIMING: artifact present (${result.finding}; n=${result.samplesPerClass}; first-bit p50 ${result.failureFirstP50Ms} ms; last-bit p50 ${result.failureLastP50Ms} ms; zero-spend p50 ${result.zeroSpendP50Ms} ms; one-spend p50 ${result.oneSpendP50Ms} ms; side-channel resistance claim NONE)\n`,
      );
    }
  } else if (args.includes("--write")) {
    const samplesIndex = args.indexOf("--samples");
    const samplesPerClass = samplesIndex >= 0 ? Number(args[samplesIndex + 1]) : 5;
    if (!Number.isInteger(samplesPerClass) || samplesPerClass < 3) {
      process.stderr.write("ZK-PSL-TIMING: --samples must be an integer >= 3\n");
      process.exit(2);
    }
    const artifact = measureTimingSidechannel({ samplesPerClass });
    writeFileSync(OUT, `${JSON.stringify(artifact, null, 2)}\n`, "utf8");
    const c = artifact.classes;
    process.stdout.write(
      `ZK-PSL-TIMING: wrote research/zk/psl-timing-sidechannel.json (${artifact.finding}; n=${samplesPerClass}; zero-spend p50 ${c.valid_spend_all_zero.summary.p50Ms} ms; one-spend p50 ${c.valid_spend_all_one.summary.p50Ms} ms; first-bit p50 ${c.invalid_first_bit.summary.p50Ms} ms; last-bit p50 ${c.invalid_last_bit.summary.p50Ms} ms; side-channel resistance claim NONE)\n`,
    );
  } else {
    process.stdout.write("Usage: node scripts/zk-psl-timing-sidechannel.mjs --write [--samples N] | --check\n");
  }
}
