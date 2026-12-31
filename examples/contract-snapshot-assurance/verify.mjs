#!/usr/bin/env node
// Independent verifier for a CG-CS/1 synthetic result file.
// Reads only the result JSON and uses node:crypto; imports no CoreGuard module.
// Usage: node examples/contract-snapshot-assurance/verify.mjs [result.json]

import fs from "node:fs";
import path from "node:path";
import { createHash, verify as edVerify } from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RECEIPT_DOMAIN = "CG-CS/1:RECEIPT";
const ASSURANCE_VERSION = "CG-CS/1";

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}
function digestObject(value) {
  return "sha256:" + createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}
function verifyBytes(message, signatureB64, publicKeyPem) {
  try {
    return edVerify(null, Buffer.from(message, "utf8"), publicKeyPem, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

function verifyReceipt(receipt, registry) {
  const errors = [];
  if (!receipt || typeof receipt !== "object") return { ok: false, errors: ["receipt is not an object"] };
  const { signature, keyId, ...unsigned } = receipt;
  if (typeof signature !== "string" || !signature) errors.push("missing receipt signature");
  const key = (registry.keys || []).find((k) => k.keyId === keyId);
  if (!key) errors.push(`receipt keyId not pinned in result registry: ${keyId}`);
  else if (key.role !== "RECEIPT_SIGNER" || key.status !== "ACTIVE") errors.push(`receipt key has invalid role/status: ${key.role}/${key.status}`);
  const core = {
    schema: unsigned.schema,
    version: unsigned.version,
    issuedAt: unsigned.issuedAt,
    status: unsigned.status,
    code: unsigned.code,
    executed: unsigned.executed,
    executorCalls: unsigned.executorCalls,
    reconciliationRequired: unsigned.reconciliationRequired,
    operationDigest: unsigned.operationDigest,
    inputDigest: unsigned.inputDigest,
    evidenceAssessment: unsigned.evidenceAssessment,
    reasons: unsigned.reasons,
  };
  const expectedId = digestObject(core);
  if (receipt.receiptId !== expectedId) errors.push("receiptId does not match receipt core fields");
  if (key) {
    const message = canonicalJson({ domain: RECEIPT_DOMAIN, version: ASSURANCE_VERSION, ...unsigned });
    if (!verifyBytes(message, signature, key.publicKeyPem)) errors.push("receipt signature does not verify");
  }
  return { ok: errors.length === 0, errors };
}

function checkRecord(record, registry, label) {
  const errors = [];
  const obs = record.observed;
  const receiptCheck = verifyReceipt(record.receipt, registry);
  if (!receiptCheck.ok) errors.push(...receiptCheck.errors.map((e) => `${label} receipt: ${e}`));
  if (record.receipt && (
    record.receipt.status !== obs.status ||
    record.receipt.code !== obs.code ||
    record.receipt.executed !== obs.executed ||
    record.receipt.executorCalls !== obs.executorCalls ||
    record.receipt.reconciliationRequired !== obs.reconciliationRequired
  )) errors.push(`${label} receipt fields do not match observed result`);
  if (["HOLD", "DENY"].includes(obs.status)) {
    if (obs.executed) errors.push(`${label} refused decision marked executed`);
    if (obs.executorCalls !== 0) errors.push(`${label} refused decision called executor`);
  }
  if (obs.status === "UNKNOWN") {
    if (obs.executed) errors.push(`${label} UNKNOWN marked executed`);
    if (!obs.reconciliationRequired) errors.push(`${label} UNKNOWN missing reconciliationRequired`);
  }
  if (obs.status === "ALLOW" && obs.executed && obs.executorCalls !== 1) errors.push(`${label} executed ALLOW must record one executor call`);
  if (obs.receiptVerified !== true) errors.push(`${label} observed.receiptVerified is not true`);
  if (obs.status === "ALLOW" && obs.executed && record.invocations !== 1) errors.push(`${label} executed ALLOW has ${record.invocations} observed executor invocations`);
  if (obs.executorCalls === 0 && record.invocations !== 0) errors.push(`${label} executor invoked despite zero executorCalls`);
  if (record.reconciliation) errors.push(...checkNested(record.reconciliation, registry, `${label} reconciliation`));
  if (record.retryAfterReconciliation) errors.push(...checkNested(record.retryAfterReconciliation, registry, `${label} retry`));
  if (record.match !== true) errors.push(`${label} expected/observed mismatch`);
  return errors;
}

function checkNested(nested, registry, label) {
  const errors = [];
  const rc = verifyReceipt(nested.receipt, registry);
  if (!rc.ok) errors.push(...rc.errors.map((e) => `${label} receipt: ${e}`));
  if (nested.match !== true) errors.push(`${label} expected/observed mismatch`);
  if (["HOLD", "DENY"].includes(nested.observed.status) && (nested.observed.executed || nested.observed.executorCalls !== 0)) {
    errors.push(`${label} refused decision executed or called executor`);
  }
  if (nested.observed.status === "UNKNOWN" && nested.observed.executed) errors.push(`${label} UNKNOWN marked executed`);
  if (nested.observed.receiptVerified !== true) errors.push(`${label} receipt not verified`);
  return errors;
}

function main() {
  const inputPath = process.argv[2] ? path.resolve(process.argv[2]) : path.join(__dirname, "result.json");
  const raw = fs.readFileSync(inputPath, "utf8");
  const result = JSON.parse(raw);
  const errors = [];
  if (result.schema !== "coreguard.contract-snapshot.result/1") errors.push("unexpected result schema");
  if (result.version !== ASSURANCE_VERSION) errors.push("unexpected assurance version");
  if (result.synthetic !== true) errors.push("result is not marked synthetic");
  if (!result.boundaryDeclaration || result.boundaryDeclaration.syntheticOnly !== true || result.boundaryDeclaration.notBeyondGlobalActualControls !== true) {
    errors.push("boundary declaration missing or overclaims");
  }
  if (!result.registry || !Array.isArray(result.registry.keys)) errors.push("result registry missing");
  const records = Array.isArray(result.results) ? result.results : [];
  if (records.length === 0) errors.push("no result records");
  if (!result.summary || result.summary.cases !== records.length) errors.push("summary.cases does not match results length");
  for (const record of records) {
    errors.push(...checkRecord(record, result.registry || { keys: [] }, record.id || "record"));
  }
  const observedMatched = records.filter((r) => r.match === true).length;
  if (!result.summary || result.summary.matched !== observedMatched) errors.push("summary.matched does not match verified records");
  if (!result.summary || !Array.isArray(result.summary.invariantViolations) || result.summary.invariantViolations.length !== 0) {
    errors.push("summary contains invariant violations");
  }
  if (records.some((r) => r.ownership !== undefined && typeof r.ownership !== "string")) errors.push("record ownership marker invalid");

  console.log(`Independent verification: ${inputPath}`);
  console.log(`  synthetic boundary: ${result.synthetic === true && result.boundaryDeclaration?.notBeyondGlobalActualControls === true ? "declared" : "MISSING"}`);
  console.log(`  records verified: ${records.length}`);
  console.log(`  expected outcomes matched: ${observedMatched}/${records.length}`);
  console.log(`  independently verified receipts: ${records.length - errors.filter((e) => e.includes("receipt")).length}/${records.length}`);
  console.log(`  external baseline: ${result.baseline?.external ? `${result.baseline.external.source} (${result.baseline.external.matched}/${result.baseline.external.cases})` : "not supplied"}`);
  if (errors.length > 0) {
    for (const error of errors.slice(0, 25)) console.log(`  FAIL: ${error}`);
    console.log(`INDEPENDENT VERIFICATION: FAIL (${errors.length} errors)`);
    process.exitCode = 1;
    return;
  }
  console.log("INDEPENDENT VERIFICATION: PASS");
  console.log("Boundary: synthetic/offline reference evidence only; not a production integration, not BeyondGlobal's baseline, and UNKNOWN is never treated as success.");
}

main();
