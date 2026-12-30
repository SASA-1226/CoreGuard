#!/usr/bin/env node
/**
 * Offline verifier for the x402 receiver-bound expectation fixture packet.
 *
 * Usage:
 *   node examples/x402-receiver-bound-expectation/verify.mjs
 *
 * The verifier checks the pinned manifest first, then replays every fixture
 * case against the reference evaluator and compares the full report with
 * expected-results.json. No network, no wallet, no chain access.
 */
import { createHash } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import {
  RE_SPEC,
  RE_BOUNDARY,
  evaluateReceiverExpectation,
} from "../../packages/x402/receiver-expectation.mjs";

const BUNDLE_DIR = dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = resolve(BUNDLE_DIR, "MANIFEST.sha256");
const REQUIRED_MANIFEST_ENTRIES = Object.freeze([
  "README.md",
  "fixtures/cases.json",
  "expected-results.json",
  "verify.mjs",
  "../../packages/x402/receiver-expectation.mjs",
  "../../packages/x402/delivery-recovery.mjs",
  "../../spec/x402-receiver-bound-expectation-v0.1.md",
  "../../spec/x402-delivery-recovery-v0.1.md",
]);

const failures = [];
const fail = (message) => failures.push(message);

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function verifyManifest() {
  if (!existsSync(MANIFEST_PATH)) {
    fail("MANIFEST.sha256 is missing");
    return 0;
  }
  const seen = new Set();
  const lines = readFileSync(MANIFEST_PATH, "utf8").split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!match) {
      fail(`malformed manifest line: ${JSON.stringify(line)}`);
      continue;
    }
    const [, expected, rel] = match;
    if (seen.has(rel)) fail(`duplicate manifest entry: ${rel}`);
    seen.add(rel);
    const abs = resolve(BUNDLE_DIR, rel);
    if (!existsSync(abs)) {
      fail(`manifest entry missing on disk: ${rel}`);
      continue;
    }
    const actual = sha256File(abs);
    if (actual !== expected) {
      fail(`manifest hash mismatch for ${rel}: expected ${expected}, actual ${actual}`);
    }
  }
  for (const rel of REQUIRED_MANIFEST_ENTRIES) {
    if (!seen.has(rel)) fail(`required manifest entry missing: ${rel}`);
  }
  return seen.size;
}

function evaluateAll(cases) {
  const results = {};
  for (const fixture of cases) {
    results[fixture.caseId] = evaluateReceiverExpectation(fixture);
  }
  return results;
}

function assertInvariants(cases, results) {
  if (cases.length !== 7) fail(`expected 7 fixture cases, found ${cases.length}`);
  const statuses = {};
  for (const c of cases) statuses[c.caseId] = results[c.caseId]?.status;

  const expect = (condition, message) => {
    if (!condition) fail(message);
  };

  expect(results["pre-existing-positive-control"]?.status === "MATCH",
    "positive control must be MATCH");
  expect(results["pre-existing-positive-control"]?.failure === null,
    "positive control must have no failure");
  expect(results["pre-existing-positive-control"]?.properties?.expectedDigestComparedToDeliveredBytes === "PASS",
    "positive control must compare delivered bytes against the receiver-held digest");

  const substitution = results["pre-existing-self-consistent-substitution"];
  expect(substitution?.status === "REFUSED", "substitution must be REFUSED");
  expect(substitution?.failure?.code === "EXPECTED_DIGEST_MISMATCH",
    "substitution must fail with EXPECTED_DIGEST_MISMATCH");
  expect(substitution?.failure?.scope === "expectation_pin",
    "substitution failure scope must be expectation_pin, not delivery");
  expect(substitution?.failure?.isDeliveryFailure === false,
    "substitution must not be classified as a delivery-byte failure");
  expect(substitution?.properties?.receiptSignature === "PASS",
    "substitution receipt must still verify as consistently signed");
  expect(substitution?.properties?.deliveredBytesIntegrity === "PASS",
    "substitution bytes must still match the receipt declaration");
  expect(isDeepStrictEqual(substitution?.codes, ["EXPECTED_DIGEST_MISMATCH"]),
    "substitution must only be refused by the receiver-held digest");

  const missing = results["pre-existing-missing-receiver-expectation"];
  expect(missing?.status === "REFUSED", "missing expectation must be REFUSED");
  expect(missing?.codes?.includes("EXPECTED_DIGEST_MISSING"),
    "missing expectation must name EXPECTED_DIGEST_MISSING");
  expect(missing?.codes?.includes("PREPARER_ID_MISSING"),
    "missing expectation must name PREPARER_ID_MISSING");
  expect(missing?.properties?.deliveredBytesIntegrity === "PASS",
    "missing expectation must not be mislabeled as a bytes mismatch");

  const preparer = results["pre-existing-unauthorized-preparer"];
  expect(preparer?.status === "REFUSED", "unauthorized preparer must be REFUSED");
  expect(preparer?.failure?.code === "PREPARER_ID_MISMATCH",
    "unauthorized preparer must fail with PREPARER_ID_MISMATCH");
  expect(preparer?.properties?.deliveredBytesIntegrity === "PASS",
    "unauthorized preparer must leave delivery integrity separate");

  const fetched = results["pre-existing-fetched-at-check-time"];
  expect(fetched?.status === "REFUSED", "check-time-fetched expectation must be REFUSED");
  expect(fetched?.failure?.code === "EXPECTATION_NOT_RECEIVER_HELD",
    "check-time-fetched expectation must fail with EXPECTATION_NOT_RECEIVER_HELD");
  expect(fetched?.expectationCoverage?.notIndependentlyEstablished?.some((x) => x.field === "expectedArtifactDigest"),
    "check-time-fetched digest must be recorded as not independently established");

  const dynamic = results["dynamic-output-bound-pre-settlement"];
  expect(dynamic?.status === "BOUND", "dynamic output case must be BOUND, not MATCH");
  expect(dynamic?.properties?.outputDigestPreSettlementExpectation === "NOT_APPLICABLE_INHERENTLY_UNAVAILABLE",
    "dynamic output digest must not claim a pre-settlement match");
  expect(dynamic?.properties?.outputDigestBoundInOriginalFulfillmentRecord === true,
    "dynamic output digest must be bound in the original fulfillment record");
  expect(dynamic?.expectationCoverage?.unavailable?.some((x) => x.field === "expectedArtifactDigest"),
    "dynamic output coverage must record the inherently unavailable digest");

  const recovery = results["recovery-supplied-digest-only"];
  expect(recovery?.status === "UNDETERMINED", "recovery-only digest must be UNDETERMINED");
  expect(recovery?.evidenceBoundaries?.includes("RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF"),
    "recovery-only digest must carry its own evidence boundary code");
  expect(recovery?.failure?.scope === "recovery_evidence_boundary",
    "recovery-only digest failure scope must be recovery_evidence_boundary");
  expect(recovery?.properties?.recoveryOriginalProof === "NOT_ESTABLISHED",
    "recovery-only digest must not prove the original bytes");

  for (const [id, status] of Object.entries(statuses)) {
    if (status === "MATCH" && id !== "pre-existing-positive-control") {
      fail(`unexpected MATCH status for ${id}`);
    }
  }
}

function main() {
  const manifestEntries = verifyManifest();
  const casesPath = resolve(BUNDLE_DIR, "fixtures/cases.json");
  const expectedPath = resolve(BUNDLE_DIR, "expected-results.json");
  if (!existsSync(casesPath) || !existsSync(expectedPath)) {
    fail("fixture cases or expected results are missing");
  } else {
    const casesPacket = JSON.parse(readFileSync(casesPath, "utf8"));
    const expectedPacket = JSON.parse(readFileSync(expectedPath, "utf8"));
    if (casesPacket.packetId !== "x402-receiver-bound-expectation-v0.1") {
      fail(`unexpected cases packetId: ${casesPacket.packetId}`);
    }
    if (expectedPacket.spec !== RE_SPEC) fail(`unexpected expected spec: ${expectedPacket.spec}`);
    if (casesPacket.cases.length !== Object.keys(expectedPacket.results).length) {
      fail("fixture case count and expected result count differ");
    }
    const actualResults = evaluateAll(casesPacket.cases);
    for (const fixture of casesPacket.cases) {
      const id = fixture.caseId;
      if (!isDeepStrictEqual(actualResults[id], expectedPacket.results[id])) {
        fail(`result drift for ${id}`);
      }
    }
    assertInvariants(casesPacket.cases, actualResults);
    console.log("packet: x402-receiver-bound-expectation-v0.1");
    console.log("spec: " + RE_SPEC);
    console.log("cases:");
    for (const fixture of casesPacket.cases) {
      const r = actualResults[fixture.caseId];
      const code = r.failure ? r.failure.code : "-";
      console.log(`  ${fixture.caseId}: ${r.status} (${code})`);
    }
    console.log("fixture results: " + (failures.length === 0 ? "7/7 exact" : "FAILED"));
  }
  console.log("manifest entries verified: " + manifestEntries);
  console.log("boundary: " + RE_BOUNDARY);
  if (failures.length > 0) {
    console.error("FAILURES:");
    for (const message of failures) console.error("  - " + message);
    process.exitCode = 1;
  } else {
    console.log("RESULT: PASS");
    process.exitCode = 0;
  }
}

main();
