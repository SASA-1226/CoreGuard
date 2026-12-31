/**
 * EVM/Core DAO on-chain range verifier — parity fixture contract tests.
 *
 * The Foundry suite (test/contract/CoreGuardRangeVerifier.t.sol) runs the
 * Solidity verifier against `fixtures/zk/psl-parity-valid.bin`. These Node
 * tests pin the fixture to the existing JavaScript circuit inputs, check the
 * documented binary layout independently, and confirm the JavaScript verifier
 * accepts the same proof and rejects the same classes of mutation.
 *
 * Boundary: the EVM verifier is self-reviewed and not deployed; protocol
 * status stays RESEARCH, zkClaim NONE, GAP-REVIEW OPEN. Gas and proof size
 * exceed the pre-registered thresholds (see docs/KNOWN-GAPS.md).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  PARITY_INPUTS,
  checkFixture,
} from "../../scripts/zk-psl-parity-fixtures.mjs";
import {
  PSL_RANGE_NAMES,
  SIGMA_PSL_SYSTEM_ID,
  SIGMA_PSL_CIRCUIT_VERSION,
  verifyPolicyProof,
} from "../../packages/zk-privacy/psl-policy-circuit.mjs";

const BIN_PATH = new URL("../../fixtures/zk/psl-parity-valid.bin", import.meta.url);
const JSON_PATH = new URL("../../fixtures/zk/psl-parity.json", import.meta.url);
const TOTAL_BYTES = 832 + 3 * 64 * 6 * 256;

function readFixture() {
  return {
    json: JSON.parse(readFileSync(JSON_PATH, "utf8")),
    binary: readFileSync(BIN_PATH),
  };
}

function flipHexField(hex, indexFromEnd = 0) {
  const chars = hex.split("");
  const i = chars.length - 1 - indexFromEnd;
  chars[i] = chars[i] === "0" ? "1" : "0";
  return chars.join("");
}

test("committed EVM parity fixture is valid and matches existing PSL inputs", () => {
  const result = checkFixture();
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.code, "FIXTURE_VALID");
  assert.equal(result.totalBytes, TOTAL_BYTES);
  assert.equal(result.jsVerdict, "PROOF_VALID");

  const { json, binary } = readFixture();
  assert.equal(RESULT_SHA256(binary), result.sha256);
  assert.equal(json.schema, "CG-ZK-1-ONCHAIN-PARITY/0.1");
  assert.equal(json.protocolStatus, "RESEARCH");
  assert.equal(json.zkClaim, "NONE");
  assert.equal(json.proofBackend, SIGMA_PSL_SYSTEM_ID);
  assert.equal(json.circuitVersion, SIGMA_PSL_CIRCUIT_VERSION);
  assert.equal(json.chain.chainId, 1116);
  assert.equal(json.chain.networkDomain, "core-dao:mainnet");
  assert.deepEqual(json.fixture, {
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
  assert.deepEqual(json.fixture, PARITY_INPUTS);
});

test("binary layout matches the documented calldata format", () => {
  const { json, binary } = readFixture();
  assert.equal(binary.length, TOTAL_BYTES);
  const hex = (offset, length) => binary.subarray(offset, offset + length).toString("hex");

  assert.equal(`sha256:${hex(0, 32)}`, json.proof.statementDigest);
  assert.equal(BigInt(`0x${hex(32, 32)}`), BigInt(`0x${json.proof.challenge}`));
  assert.equal(hex(64, 256), json.publicInputs.spendCommitment);
  assert.equal(hex(320, 256), json.publicInputs.limitCommitment);
  assert.equal(hex(576, 256), json.proof.commitmentDifference);

  let offset = 832;
  for (const name of PSL_RANGE_NAMES) {
    for (let i = 0; i < 64; i += 1) {
      for (const key of ["c", "r0", "r1", "e0", "z0", "z1"]) {
        assert.equal(hex(offset, 256), json.proof.ranges[name].bits[i][key], `${name}[${i}].${key}`);
        offset += 256;
      }
    }
  }
  assert.equal(offset, TOTAL_BYTES);
});

test("JavaScript verifier accepts the fixture and rejects the EVM mutation classes", () => {
  const { json } = readFixture();
  const valid = verifyPolicyProof(json.proof, json.publicInputs);
  assert.equal(valid.accepted, true);
  assert.equal(valid.code, "PROOF_VALID");
  assert.equal(valid.zkClaim, "NONE");
  assert.equal(valid.protocolStatus, "RESEARCH");

  const clone = () => JSON.parse(JSON.stringify(json.proof));
  const bits = (proof, name) => proof.ranges[name].bits;

  const cases = [
    {
      name: "challenge",
      mutate: (proof) => { proof.challenge = flipHexField(proof.challenge); },
      expected: "PROOF_INVALID",
    },
    {
      name: "statementDigest",
      mutate: (proof) => { proof.statementDigest = flipHexField(proof.statementDigest); },
      expected: "CONTEXT_MISMATCH",
    },
    {
      name: "commitmentDifference",
      mutate: (proof) => { proof.commitmentDifference = flipHexField(proof.commitmentDifference); },
      expected: "PROOF_INVALID",
    },
    {
      name: "last bit z0",
      mutate: (proof) => { bits(proof, "difference")[63].z0 = flipHexField(bits(proof, "difference")[63].z0); },
      expected: "PROOF_INVALID",
    },
    {
      name: "last bit e0",
      mutate: (proof) => { bits(proof, "difference")[63].e0 = flipHexField(bits(proof, "difference")[63].e0); },
      expected: "PROOF_INVALID",
    },
  ];

  for (const item of cases) {
    const mutated = clone();
    item.mutate(mutated);
    const result = verifyPolicyProof(mutated, json.publicInputs);
    assert.equal(result.accepted, false, `${item.name} was accepted`);
    assert.equal(result.code, item.expected, `${item.name} returned ${result.code}: ${result.reason}`);
  }
});

function RESULT_SHA256(buffer) {
  return `sha256:${createHash("sha256").update(buffer).digest("hex")}`;
}
