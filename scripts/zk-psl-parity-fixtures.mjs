#!/usr/bin/env node
/**
 * zk-psl-parity-fixtures.mjs — committed parity fixture for the EVM range
 * verifier (`contracts/CoreGuardRangeVerifier.sol`).
 *
 * The fixture uses the same inputs as the PSL policy circuit tests and the
 * pre-registered benchmark: spend=918273555, limit=1876543213, fixed blindings,
 * policy "v1"/"2026-12", receipt "receipt-1", chainId 1116, networkDomain
 * "core-dao:mainnet". The proof is produced by the existing JavaScript
 * `proveSpendingPolicy` and accepted by the existing `verifyPolicyProof`.
 *
 * The binary layout is the exact calldata input of `verifyRangeProof(bytes)`:
 *   [0..31] statementDigest (raw sha256 bytes)
 *   [32..63] master challenge (32-byte big-endian)
 *   [64..319] spendCommitment
 *   [320..575] limitCommitment
 *   [576..831] commitmentDifference
 *   [832..] 3 ranges x 64 bits x (c, r0, r1, e0, z0, z1), each 256 bytes.
 *
 * Usage:
 *   node scripts/zk-psl-parity-fixtures.mjs --write
 *   node scripts/zk-psl-parity-fixtures.mjs --check
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  SIGMA_PSL_SYSTEM_ID,
  SIGMA_PSL_CIRCUIT_VERSION,
  SIGMA_PSL_CLAIM_PREDICATE,
  PSL_RANGE_NAMES,
  commitAmount,
  createPolicyDocument,
  createReceiptDocument,
  policyDigest,
  receiptDigest,
  pslDomainDigest,
  proveSpendingPolicy,
  verifyPolicyProof,
} from "../packages/zk-privacy/psl-policy-circuit.mjs";
import { sealEnvelope, publicInputsDigestOf } from "../packages/zk-privacy/index.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = join(REPO, "fixtures", "zk");
const JSON_PATH = join(OUT_DIR, "psl-parity.json");
const BIN_PATH = join(OUT_DIR, "psl-parity-valid.bin");

export const PARITY_INPUTS = Object.freeze({
  spend: 918273555,
  limit: 1876543213,
  spendBlinding: "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
  limitBlinding: "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0",
  policyVersion: "v1",
  periodId: "2026-12",
  receiptId: "receipt-1",
  chainId: 1116,
  networkDomain: "core-dao:mainnet",
});

const TOTAL_BYTES = 832 + 3 * 64 * 6 * 256;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const FIELD_RE = /^[0-9a-f]{512}$/;

const hex32 = (value) => {
  const h = BigInt(value).toString(16);
  if (h.length > 64) throw new Error("value does not fit 32 bytes");
  return h.padStart(64, "0");
};

const fieldBytes = (hex, label) => {
  if (typeof hex !== "string" || !FIELD_RE.test(hex)) throw new Error(`${label} is not 512 lowercase hex`);
  const x = BigInt("0x" + hex);
  if (x <= 0n) throw new Error(`${label} must be non-zero`);
  return Buffer.from(hex, "hex");
};

function encodeProof({ proof, publicInputs }) {
  if (!HASH_RE.test(proof.statementDigest)) throw new Error("statementDigest is not a sha256 hash");
  const parts = [
    Buffer.from(proof.statementDigest.slice("sha256:".length), "hex"),
    Buffer.from(hex32(BigInt("0x" + proof.challenge)), "hex"),
    fieldBytes(publicInputs.spendCommitment, "spendCommitment"),
    fieldBytes(publicInputs.limitCommitment, "limitCommitment"),
    fieldBytes(proof.commitmentDifference, "commitmentDifference"),
  ];
  for (const name of PSL_RANGE_NAMES) {
    const bits = proof.ranges?.[name]?.bits;
    if (!Array.isArray(bits) || bits.length !== 64) throw new Error(`ranges.${name}.bits must have 64 entries`);
    for (const [i, bit] of bits.entries()) {
      for (const key of ["c", "r0", "r1", "e0", "z0", "z1"]) {
        parts.push(fieldBytes(bit[key], `ranges.${name}.bits[${i}].${key}`));
      }
    }
  }
  const out = Buffer.concat(parts);
  if (out.length !== TOTAL_BYTES) throw new Error(`encoded proof is ${out.length} bytes, expected ${TOTAL_BYTES}`);
  return out;
}

function decodeProof(buffer) {
  if (buffer.length !== TOTAL_BYTES) throw new Error(`binary fixture is ${buffer.length} bytes, expected ${TOTAL_BYTES}`);
  const read32 = (off) => `0x${buffer.subarray(off, off + 32).toString("hex")}`;
  const readField = (off) => buffer.subarray(off, off + 256).toString("hex");
  let offset = 0;
  const statementDigest = `sha256:${buffer.subarray(offset, offset + 32).toString("hex")}`;
  offset += 32;
  const challenge = hex32(read32(offset));
  offset += 32;
  const spendCommitment = readField(offset);
  offset += 256;
  const limitCommitment = readField(offset);
  offset += 256;
  const commitmentDifference = readField(offset);
  offset += 256;
  const ranges = {};
  for (const name of PSL_RANGE_NAMES) {
    const bits = [];
    for (let i = 0; i < 64; i += 1) {
      const bit = {};
      for (const key of ["c", "r0", "r1", "e0", "z0", "z1"]) {
        bit[key] = readField(offset);
        offset += 256;
      }
      bits.push(bit);
    }
    ranges[name] = { bits };
  }
  if (offset !== TOTAL_BYTES) throw new Error("binary fixture parser drifted");
  return { statementDigest, challenge, spendCommitment, limitCommitment, commitmentDifference, ranges };
}

export function buildFixture() {
  const spendCommitment = commitAmount(PARITY_INPUTS.spend, PARITY_INPUTS.spendBlinding).commitment;
  const limitCommitment = commitAmount(PARITY_INPUTS.limit, PARITY_INPUTS.limitBlinding).commitment;
  const policy = createPolicyDocument({
    policyVersion: PARITY_INPUTS.policyVersion,
    periodId: PARITY_INPUTS.periodId,
    limitCommitment,
  });
  const receipt = createReceiptDocument({
    receiptId: PARITY_INPUTS.receiptId,
    policy,
    spendCommitment,
    chainId: PARITY_INPUTS.chainId,
    networkDomain: PARITY_INPUTS.networkDomain,
  });
  const domain = Object.freeze({
    chainId: PARITY_INPUTS.chainId,
    networkDomain: PARITY_INPUTS.networkDomain,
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
    throw new Error("fixture public inputs digest drifted");
  }
  const domainCheck = pslDomainDigest(domain);
  if (!domainCheck.ok) throw new Error(`fixture domain invalid: ${domainCheck.reason}`);
  const proven = proveSpendingPolicy({
    spend: PARITY_INPUTS.spend,
    limit: PARITY_INPUTS.limit,
    spendBlinding: PARITY_INPUTS.spendBlinding,
    limitBlinding: PARITY_INPUTS.limitBlinding,
    policy,
    receipt,
    domain,
    publicInputsDigest: envelope.publicInputsDigest,
  });
  const jsResult = verifyPolicyProof(proven.proof, proven.publicInputs);
  if (!jsResult.accepted) throw new Error(`JS verifier rejected the generated fixture: ${jsResult.code} ${jsResult.reason}`);
  return {
    schema: "CG-ZK-1-ONCHAIN-PARITY/0.1",
    protocol: "CG-ZK/1",
    protocolStatus: "RESEARCH",
    zkClaim: "NONE",
    proofBackend: SIGMA_PSL_SYSTEM_ID,
    circuitVersion: SIGMA_PSL_CIRCUIT_VERSION,
    note: "Committed parity fixture generated by the existing JavaScript PSL circuit and checked by both the JavaScript verifier and contracts/CoreGuardRangeVerifier.sol. Self-reviewed only; not an independent audit.",
    chain: { chainId: PARITY_INPUTS.chainId, networkDomain: PARITY_INPUTS.networkDomain },
    fixture: { ...PARITY_INPUTS },
    jsVerdict: { accepted: jsResult.accepted, code: jsResult.code, zkClaim: jsResult.zkClaim },
    binary: {
      path: "fixtures/zk/psl-parity-valid.bin",
      totalBytes: TOTAL_BYTES,
      layout: "statementDigest(32) | challenge(32) | spendCommitment(256) | limitCommitment(256) | commitmentDifference(256) | 3 ranges x 64 bits x (c,r0,r1,e0,z0,z1 each 256)",
    },
    proof: proven.proof,
    publicInputs: proven.publicInputs,
  };
}

export function checkFixture() {
  if (!existsSync(JSON_PATH) || !existsSync(BIN_PATH)) {
    return { ok: false, code: "FIXTURE_MISSING", reason: "run node scripts/zk-psl-parity-fixtures.mjs --write" };
  }
  const json = JSON.parse(readFileSync(JSON_PATH, "utf8"));
  const buffer = readFileSync(BIN_PATH);
  const jsResult = verifyPolicyProof(json.proof, json.publicInputs);
  if (!jsResult.accepted || jsResult.code !== "PROOF_VALID") {
    return { ok: false, code: "JS_REJECTED", reason: `${jsResult.code}: ${jsResult.reason}` };
  }
  for (const [key, value] of Object.entries(PARITY_INPUTS)) {
    if (json.fixture?.[key] !== value) return { ok: false, code: "INPUT_DRIFT", reason: `fixture.${key}` };
  }
  if (json.chain?.chainId !== 1116 || json.chain?.networkDomain !== "core-dao:mainnet") {
    return { ok: false, code: "CHAIN_DRIFT", reason: "fixture chain is not Core DAO mainnet" };
  }
  let decoded;
  try {
    decoded = decodeProof(buffer);
  } catch (error) {
    return { ok: false, code: "BINARY_INVALID", reason: error.message };
  }
  const expected = encodeProof(json);
  if (!buffer.equals(expected)) return { ok: false, code: "BINARY_DRIFT", reason: "binary fixture does not match JSON proof" };
  if (decoded.statementDigest !== json.proof.statementDigest) {
    return { ok: false, code: "STATEMENT_DRIFT", reason: "statementDigest mismatch" };
  }
  if (decoded.challenge !== hex32(BigInt("0x" + json.proof.challenge))) {
    return { ok: false, code: "CHALLENGE_DRIFT", reason: "challenge mismatch" };
  }
  if (decoded.spendCommitment !== json.publicInputs.spendCommitment || decoded.limitCommitment !== json.publicInputs.limitCommitment) {
    return { ok: false, code: "COMMITMENT_DRIFT", reason: "commitment mismatch" };
  }
  if (decoded.commitmentDifference !== json.proof.commitmentDifference) {
    return { ok: false, code: "DIFFERENCE_DRIFT", reason: "difference commitment mismatch" };
  }
  for (const name of PSL_RANGE_NAMES) {
    for (let i = 0; i < 64; i += 1) {
      for (const key of ["c", "r0", "r1", "e0", "z0", "z1"]) {
        if (decoded.ranges[name].bits[i][key] !== json.proof.ranges[name].bits[i][key]) {
          return { ok: false, code: "BIT_DRIFT", reason: `ranges.${name}.bits[${i}].${key}` };
        }
      }
    }
  }
  return {
    ok: true,
    code: "FIXTURE_VALID",
    sha256: `sha256:${createHash("sha256").update(buffer).digest("hex")}`,
    totalBytes: buffer.length,
    jsVerdict: jsResult.code,
    inputs: json.fixture,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes("--write")) {
    const fixture = buildFixture();
    const binary = encodeProof(fixture);
    mkdirSync(OUT_DIR, { recursive: true });
    writeFileSync(BIN_PATH, binary);
    writeFileSync(JSON_PATH, `${JSON.stringify(fixture, null, 2)}\n`, "utf8");
    const sha = createHash("sha256").update(binary).digest("hex");
    process.stdout.write(`ZK-PSL-PARITY: wrote ${JSON_PATH} and ${BIN_PATH} (${binary.length} bytes, sha256:${sha}, JS ${fixture.jsVerdict.code})\n`);
  } else if (args.includes("--check")) {
    const result = checkFixture();
    if (!result.ok) {
      process.stderr.write(`ZK-PSL-PARITY: FAIL ${result.code}: ${result.reason}\n`);
      process.exitCode = 1;
    } else {
      process.stdout.write(
        `ZK-PSL-PARITY: OK (${result.totalBytes} bytes, ${result.sha256}, JS ${result.jsVerdict}, chain ${result.inputs.chainId}/${result.inputs.networkDomain})\n`,
      );
    }
  } else {
    process.stdout.write("Usage: node scripts/zk-psl-parity-fixtures.mjs --write | --check\n");
  }
}
