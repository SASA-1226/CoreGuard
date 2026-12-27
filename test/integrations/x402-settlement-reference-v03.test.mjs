import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  PACKET_ID,
  SPEC,
  canonicalJson,
  decodeBase58,
  gradeSettleResponse,
  isSolanaSignatureBase58,
  packetDigest,
  runPacket,
} from "../../packages/x402/settlement-reference-v03.mjs";
import { gradeSettleResponse as gradeV02 } from "../../packages/x402/settlement-reference-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-settlement-reference-v0.3.json");
const GUARD = join(REPO, "scripts", "x402-settlement-reference-v03-sync.mjs");
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT = runPacket(PACKET);
const set = new Map(REPORT.settleCases.map((c) => [c.caseId, c.actual]));
const obs = new Map(REPORT.observationCases.map((c) => [c.caseId, c.actual]));
const clone = (v) => JSON.parse(JSON.stringify(v));
const REPORT_SHA256 = "e63bf250c65333e9ff876631082d1563c341e69c27493fff1f5a5160f32fa0b5";
const REPORT_BYTES = 19891;
const SOLANA = "solana:mainnet";
const SOLANA_64 = "5".repeat(64);

test("settlement reference v0.3: frozen 62-vector packet passes 62/62, v0.2 and v0.1 stay frozen", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.supersedes, "x402-settlement-reference-v0.2");
  assert.equal(PACKET.source.commit, "e3dc7aaa");
  assert.equal(PACKET.source.priorPacketsFrozen, true);
  assert.equal(REPORT.settleCases.length, 49);
  assert.equal(REPORT.observationCases.length, 13);
  assert.equal(REPORT.passed, 62);
  assert.equal(REPORT.failed, 0);
  assert.equal(packetDigest(PACKET), "7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57");
  const line = canonicalJson(REPORT) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(createHash("sha256").update(line).digest("hex"), REPORT_SHA256);
  for (const [, row] of obs) assert.equal(row.licensesFreshPayment, false);
});

test("settlement reference v0.3 sync guard: packet pin, shape, v0.3 runtime and v0.2/v0.1 baselines pass 5/5", () => {
  const run = spawnSync(process.execPath, [GUARD, "--json"], { cwd: REPO, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const summary = JSON.parse(run.stdout);
  assert.equal(summary.passed, 5);
  assert.equal(summary.failed, 0);
  assert.deepEqual(summary.checks.map((c) => [c.id, c.ok]), [
    ["packet_digest", true],
    ["packet_shape", true],
    ["v03_runtime", true],
    ["v02_baseline", true],
    ["v01_baseline", true],
  ]);
});

test("Solana tx_hash is the 64-byte signature encoded in base58: decoded length decides, not character count", () => {
  // Reference encodings (synthetic bytes only; no chain lookup).
  assert.equal(decodeBase58("5".repeat(88)).length, 64);
  assert.equal(decodeBase58("1".repeat(64)).length, 64);
  assert.equal(decodeBase58("1".repeat(63) + "2").length, 64);
  assert.equal(decodeBase58(SOLANA_64).length, 47);
  assert.equal(decodeBase58("5".repeat(89)).length, 65);
  assert.equal(decodeBase58("5".repeat(87) + "0"), null);
  assert.equal(isSolanaSignatureBase58("5".repeat(88)), true);
  assert.equal(isSolanaSignatureBase58(SOLANA_64), false);
  assert.equal(isSolanaSignatureBase58("5".repeat(89)), false);

  for (const id of [
    "solana-signature-base58-typed",
    "solana-64zero-bytes-base58-typed",
    "solana-leading-zero-byte-short-base58-typed",
  ]) {
    const row = set.get(id);
    assert.equal(row.referenceGrade, "typed", id);
    assert.equal(row.canonicalRule, "solana-signature-base58-64bytes", id);
    assert.equal(row.checkable, true, id);
    assert.equal(row.actionable, true, id);
    assert.equal(row.hold, false, id);
    assert.deepEqual(row.checkableFields, { network: SOLANA, decodedBytes: 64 }, id);
  }

  const short = set.get("solana-64char-base58-decodes-short-malformed");
  assert.equal(short.referenceGrade, "malformed");
  assert.equal(short.gradeReason, "noncanonical_tx_hash");
  assert.equal(short.hold, true);
  assert.equal(short.actionable, false);
  assert.equal(short.canonicalRule, "solana-signature-base58-64bytes");
  assert.deepEqual(short.checkableFields, { network: SOLANA, decodedBytes: 64 });

  const over = set.get("solana-89char-base58-decodes-65bytes-malformed");
  assert.equal(over.referenceGrade, "malformed");
  assert.equal(over.gradeReason, "noncanonical_tx_hash");
  const nonAlpha = set.get("solana-base58-nonalphabet-malformed");
  assert.equal(nonAlpha.referenceGrade, "malformed");
  assert.equal(nonAlpha.gradeReason, "noncanonical_tx_hash");

  // The old 64-character floor admitted this 47-byte string; v0.2 still shows
  // that behaviour, v0.3 holds it malformed without editing v0.2.
  const directInput = {
    response: { success: true, transaction: SOLANA_64, network: SOLANA, reference: { type: "tx_hash", value: SOLANA_64 } },
  };
  const v02 = gradeV02(directInput);
  assert.equal(v02.referenceGrade, "typed");
  assert.deepEqual(v02.checkableFields, { network: SOLANA });
  const v03 = gradeSettleResponse(directInput);
  assert.equal(v03.referenceGrade, "malformed");
  assert.equal(v03.gradeReason, "noncanonical_tx_hash");
  assert.equal(v03.hold, true);
  assert.equal(v03.actionable, false);
  assert.deepEqual(v03.checkableFields, { network: SOLANA, decodedBytes: 64 });

  // No padding or truncation: a short decoded value never becomes typed.
  const padded = gradeSettleResponse({
    response: {
      success: true,
      transaction: "1".repeat(63),
      network: SOLANA,
      reference: { type: "tx_hash", value: "1".repeat(63) },
    },
  });
  assert.equal(padded.referenceGrade, "malformed");
  assert.equal(padded.gradeReason, "noncanonical_tx_hash");
});

test("rule 7 seam: recognized binding or network with no defined canonical form grades unknown, not malformed", () => {
  for (const id of [
    "recognized-binding-without-canonical-form-unknown",
    "recognized-binding-without-canonical-form-empty-transaction-unknown",
  ]) {
    const row = set.get(id);
    assert.equal(row.referenceGrade, "unknown", id);
    assert.equal(row.gradeReason, "recognized_binding_without_canonical_form", id);
    assert.equal(row.hold, false, id);
    assert.equal(row.actionable, false, id);
    assert.equal(row.checkable, false, id);
    assert.equal(row.canonicalRule, null, id);
  }
  for (const id of [
    "recognized-network-without-canonical-form-unknown",
    "recognized-network-family-without-canonical-form-unknown",
  ]) {
    const row = set.get(id);
    assert.equal(row.referenceGrade, "unknown", id);
    assert.equal(row.gradeReason, "recognized_network_without_canonical_form", id);
    assert.equal(row.hold, false, id);
    assert.equal(row.actionable, false, id);
    assert.equal(row.checkable, false, id);
    assert.equal(row.canonicalRule, null, id);
  }
  // Unrecognized network/binding also grades unknown (not malformed), with a
  // distinct reason, and a recognized binding that defines a pattern still types.
  const unsupported = set.get("unsupported-network-unknown");
  assert.equal(unsupported.referenceGrade, "unknown");
  assert.equal(unsupported.gradeReason, "canonical_form_undefined_for_network");
  assert.equal(unsupported.hold, false);
  const unknownScheme = set.get("unknown-commitment-scheme-unknown");
  assert.equal(unknownScheme.referenceGrade, "unknown");
  assert.equal(unknownScheme.gradeReason, "commitment_scheme_unrecognized");
  assert.equal(unknownScheme.hold, false);
  const typed = set.get("commitment-known-scheme-pattern-typed");
  assert.equal(typed.referenceGrade, "typed");
  assert.equal(typed.canonicalRule, "commitment-scheme:hex8");
  assert.equal(typed.hold, false);
  assert.equal(typed.actionable, true);

  // Direct calls: null pattern = recognized, no defined form; absent = unrecognized.
  const recognized = gradeSettleResponse({
    response: {
      success: true,
      transaction: "anything-at-all",
      network: "eip155:84532",
      reference: { type: "commitment", value: "anything-at-all", scheme: "prose-only" },
    },
    knownSchemes: { "prose-only": null },
  });
  assert.equal(recognized.referenceGrade, "unknown");
  assert.equal(recognized.gradeReason, "recognized_binding_without_canonical_form");
  assert.equal(recognized.hold, false);
  const unrecognized = gradeSettleResponse({
    response: {
      success: true,
      transaction: "anything-at-all",
      network: "eip155:84532",
      reference: { type: "commitment", value: "anything-at-all", scheme: "not-listed" },
    },
    knownSchemes: { "prose-only": null },
  });
  assert.equal(unrecognized.referenceGrade, "unknown");
  assert.equal(unrecognized.gradeReason, "commitment_scheme_unrecognized");
  assert.equal(unrecognized.hold, false);
});

test("Solana and rule 7 rows agree with direct calls and never mutate their inputs", () => {
  const direct = gradeSettleResponse({
    response: {
      success: true,
      transaction: "1".repeat(64),
      network: SOLANA,
      reference: { type: "tx_hash", value: "1".repeat(64) },
    },
  });
  assert.equal(canonicalJson(direct), canonicalJson(set.get("solana-64zero-bytes-base58-typed")));

  const input = {
    response: {
      success: true,
      transaction: "opaque",
      network: "cosmos:cosmoshub-4",
      reference: { type: "tx_hash", value: "opaque" },
    },
    recognizedNetworks: ["cosmos:*"],
  };
  const snapshot = clone(input);
  const result = gradeSettleResponse(input);
  assert.equal(result.referenceGrade, "unknown");
  assert.equal(result.gradeReason, "recognized_network_without_canonical_form");
  assert.equal(result.hold, false);
  assert.deepEqual(input, snapshot);

  assert.ok(CLAIM_BOUNDARY.includes("64-byte transaction signature encoded in base58"));
  assert.ok(CLAIM_BOUNDARY.includes("grades unknown, not malformed"));
  const rule7 = PACKET.rules.find((r) => r.startsWith("Missing qualifier"));
  assert.ok(rule7.includes("A recognized binding or network with no defined canonical form grades unknown (not malformed)"));
  assert.ok(PACKET.canonicalForms.tx_hash["solana:*"].includes("exactly 64 decoded bytes"));
  assert.equal(PACKET.canonicalForms.tx_hash["solana:*"].includes("{64,88}"), false);
});

test("negative controls: mutating Solana and rule 7 expectations bites both ways", () => {
  const mutatedSolana = clone(PACKET);
  mutatedSolana.settleVectors.find((v) => v.id === "solana-64char-base58-decodes-short-malformed").expect.referenceGrade = "typed";
  assert.equal(runPacket(mutatedSolana).failed, 1);

  const mutatedSeam = clone(PACKET);
  mutatedSeam.settleVectors.find((v) => v.id === "recognized-binding-without-canonical-form-unknown").expect.referenceGrade = "malformed";
  assert.equal(runPacket(mutatedSeam).failed, 1);

  const mutatedNetwork = clone(PACKET);
  mutatedNetwork.settleVectors.find((v) => v.id === "recognized-network-without-canonical-form-unknown").expect.hold = true;
  assert.equal(runPacket(mutatedNetwork).failed, 1);
});
