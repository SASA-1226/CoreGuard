#!/usr/bin/env node
/**
 * build-x402-settlement-reference-v03-packet.mjs — writes the frozen v0.3
 * settlement-reference packet from the frozen v0.2 packet plus the e3dc7aaa
 * tightenings in x402 PR #4913 §5.3.3: Solana tx_hash is the 64-byte
 * transaction signature encoded in base58 (decoded byte length exactly 64,
 * no character-length floor), and a recognized binding or network with no
 * defined canonical form grades unknown (not malformed).
 *
 * Usage:
 *   node scripts/build-x402-settlement-reference-v03-packet.mjs [--write]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  PACKET_ID,
  SPEC,
  canonicalJson,
  gradeSettleResponse,
  recordObservation,
  runPacket,
} from "../packages/x402/settlement-reference-v03.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const V02_PATH = join(REPO, "spec", "x402-settlement-reference-v0.2.json");
const V03_PATH = join(REPO, "spec", "x402-settlement-reference-v0.3.json");

const SOLANA_MAINNET = "solana:mainnet";
const SOLANA_88 = "5".repeat(88); // decodes to exactly 64 bytes (existing v0.2 fixture)
const SOLANA_64 = "5".repeat(64); // 64 chars, decodes to 47 bytes: NOT a signature
const SOLANA_89 = "5".repeat(89); // 89 chars, decodes to 65 bytes
const SOLANA_64_ZEROS = "1".repeat(64); // 64 zero bytes, decodes to exactly 64
const SOLANA_63_ZEROS_ONE = "1".repeat(63) + "2"; // 63 zero bytes + 0x01
const SOLANA_BAD_CHAR = "5".repeat(87) + "0"; // 0 is not in the base58 alphabet

const packet = JSON.parse(readFileSync(V02_PATH, "utf8"));
packet.packetId = PACKET_ID;
packet.spec = SPEC;
packet.supersedes = "x402-settlement-reference-v0.2";
packet.scope =
  "Executable form of the x402 v2 §5.3.3 settlement-reference rules (PR #4913, issue #4891) plus the append-only observation record that reads a reference. v0.3 folds the e3dc7aaa wording: Solana tx_hash is the 64-byte transaction signature encoded in base58 (decoded byte length exactly 64, no character-length floor or ceiling), and a recognized binding or network with no defined canonical form grades unknown (not malformed). v0.1 and v0.2 packets stay frozen. Offline and deterministic.";
packet.source = {
  pr: "https://github.com/x402-foundation/x402/pull/4913",
  commit: "e3dc7aaa",
  minia2aukComment: "8126497297",
  priorPackets: ["spec/x402-settlement-reference-v0.1.json", "spec/x402-settlement-reference-v0.2.json"],
  priorPacketsFrozen: true,
};
packet.claimBoundary = CLAIM_BOUNDARY;
packet.canonicalForms = {
  tx_hash: {
    "eip155:*": "^0x[0-9a-f]{64}$ (evm-txhash-0x64hex-lowercase)",
    "solana:*":
      "base58 of exactly 64 decoded bytes (solana-signature-base58-64bytes; no character-length floor or ceiling; canonical encodings are 64-88 chars depending on leading zero bytes)",
    "hedera:*":
      "^[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]{1,19}-[0-9]{1,9}$ (hedera-txid-mirror-dashes; the SDK @/. spelling holds malformed)",
    other:
      "unknown: canonical form undefined for this network; a recognized network with no defined form grades unknown, not malformed",
  },
  commitment:
    "canonical form supplied by the recognized scheme id; an unrecognized scheme or a recognized binding with no defined canonical form grades unknown (not malformed)",
  clearing_digest: packet.canonicalForms.clearing_digest,
  psp_reference: packet.canonicalForms.psp_reference,
  none: packet.canonicalForms.none,
};
packet.rules = [
  ...packet.rules.map((rule) =>
    rule.startsWith("Missing qualifier")
      ? "Missing qualifier (scheme for commitment, algorithm for clearing_digest, issuer for psp_reference) or an unrecognized commitment scheme grades unknown. A recognized binding or network with no defined canonical form grades unknown (not malformed)."
      : rule,
  ),
  "Solana tx_hash canonical form is the 64-byte transaction signature encoded in base58: base58 alphabet only, decoded byte length exactly 64, no character-length floor or ceiling. A base58 string that decodes to any other byte length (including a 64-character string that decodes short) holds malformed; nothing is padded, truncated or re-encoded.",
];

const settle = (response, extra = {}) => ({ response, ...extra });

const newSettleVectors = [
  {
    id: "solana-64zero-bytes-base58-typed",
    description:
      "64 zero bytes encoded as 64 '1' characters is a real 64-byte signature encoding. Typed and checkable; decodedBytes 64, no character-length floor.",
    input: settle({
      success: true,
      transaction: SOLANA_64_ZEROS,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_64_ZEROS },
    }),
  },
  {
    id: "solana-leading-zero-byte-short-base58-typed",
    description:
      "63 zero bytes plus 0x01 encodes to 64 characters ('1' x 63 + '2') and decodes to exactly 64 bytes. Typed; confirms a short canonical encoding is accepted when decoded length is right.",
    input: settle({
      success: true,
      transaction: SOLANA_63_ZEROS_ONE,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_63_ZEROS_ONE },
    }),
  },
  {
    id: "solana-64char-base58-decodes-short-malformed",
    description:
      "A 64-character base58 string ('5' x 64) decodes to 47 bytes, not a 64-byte signature. The old 64-character floor admitted it; decoding holds it malformed, never padded.",
    input: settle({
      success: true,
      transaction: SOLANA_64,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_64 },
    }),
  },
  {
    id: "solana-89char-base58-decodes-65bytes-malformed",
    description:
      "An 89-character base58 string ('5' x 89) decodes to 65 bytes. No character ceiling is needed: decoded byte length does the work and the value holds malformed.",
    input: settle({
      success: true,
      transaction: SOLANA_89,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_89 },
    }),
  },
  {
    id: "solana-base58-nonalphabet-malformed",
    description:
      "A value containing '0' is not base58. Holds malformed as noncanonical_tx_hash; alphabet check precedes decoding.",
    input: settle({
      success: true,
      transaction: SOLANA_BAD_CHAR,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_BAD_CHAR },
    }),
  },
  {
    id: "recognized-binding-without-canonical-form-unknown",
    description:
      "Rule 7 seam: scheme prose-only is recognized (present in knownSchemes with no canonical form defined) but has no pattern. Grades unknown, not malformed, hold false, actionable false.",
    input: settle(
      {
        success: true,
        transaction: "opaque-value-0001",
        network: "eip155:84532",
        reference: { type: "commitment", value: "opaque-value-0001", scheme: "prose-only" },
      },
      { knownSchemes: { "prose-only": null } },
    ),
  },
  {
    id: "recognized-binding-without-canonical-form-empty-transaction-unknown",
    description:
      "The same recognized binding with no defined form beside an empty transaction (allowed for commitment) still grades unknown, not malformed; there is no form for the value to fail.",
    input: settle(
      {
        success: true,
        transaction: "",
        network: "eip155:84532",
        reference: { type: "commitment", value: "not-a-defined-form", scheme: "prose-only" },
      },
      { knownSchemes: { "prose-only": null } },
    ),
  },
  {
    id: "recognized-network-without-canonical-form-unknown",
    description:
      "Network cosmos:cosmoshub-4 is recognized (listed in recognizedNetworks) but has no defined canonical form for tx_hash. Grades unknown, not malformed, hold false, actionable false.",
    input: settle(
      {
        success: true,
        transaction: "opaque-cosmos-reference",
        network: "cosmos:cosmoshub-4",
        reference: { type: "tx_hash", value: "opaque-cosmos-reference" },
      },
      { recognizedNetworks: ["cosmos:cosmoshub-4"] },
    ),
  },
  {
    id: "recognized-network-family-without-canonical-form-unknown",
    description:
      "The same recognized binding seam for a network family wildcard: recognizedNetworks ['cosmos:*'] recognizes cosmos:cosmoshub-4 with no form defined, so tx_hash grades unknown, not malformed.",
    input: settle(
      {
        success: true,
        transaction: "not-a-canonical-form",
        network: "cosmos:cosmoshub-4",
        reference: { type: "tx_hash", value: "not-a-canonical-form" },
      },
      { recognizedNetworks: ["cosmos:*"] },
    ),
  },
  {
    id: "commitment-known-scheme-pattern-typed",
    description:
      "A recognized commitment scheme with a defined pattern still grades typed when the value and transaction both match: hex8 ^[0-9a-f]{8}$ on deadbeef. Closes the other side of rule 7.",
    input: settle(
      {
        success: true,
        transaction: "deadbeef",
        network: "eip155:84532",
        reference: { type: "commitment", value: "deadbeef", scheme: "hex8" },
      },
      { knownSchemes: { hex8: "^[0-9a-f]{8}$" } },
    ),
  },
];

const summarizeSettle = (result) => ({
  outcome: result.outcome,
  errorReason: result.errorReason,
  nonTerminal: result.nonTerminal,
  referenceGrade: result.referenceGrade,
  gradeReason: result.gradeReason,
  checkable: result.checkable,
  canonicalRule: result.canonicalRule,
  checkableFields: result.checkableFields,
  actionable: result.actionable,
  hold: result.hold,
  disagreement: result.disagreement,
});
const summarizeObservation = (record) => ({
  state: record.observation.state,
  nextAction: record.observation.nextAction,
  actionable: record.observation.actionable,
  terminal: record.observation.terminal,
  licensesFreshPayment: record.observation.licensesFreshPayment,
  observationsCount: record.observations.length,
  stateTrail: record.observations.map((o) => o.state),
});

// Recompute every expectation from the frozen vectors under the v0.3 rules;
// v0.2's Solana row now reports decodedBytes 64 and the 64bytes rule name.
packet.settleVectors = [
  ...packet.settleVectors.map((v) => ({ ...v, expect: summarizeSettle(gradeSettleResponse(v.input)) })),
  ...newSettleVectors.map((v) => ({ ...v, expect: summarizeSettle(gradeSettleResponse(v.input)) })),
];
packet.observationVectors = packet.observationVectors.map((v) => ({
  ...v,
  expect: summarizeObservation(recordObservation(v.input)),
}));

const text = JSON.stringify(packet, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(V03_PATH, text, "utf8");
const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const report = runPacket(packet);
const reportText = canonicalJson(report) + "\n";
process.stdout.write(
  JSON.stringify(
    {
      packetPath: V03_PATH,
      packetBytes: Buffer.byteLength(text, "utf8"),
      packetSha256: sha(text),
      settleVectors: packet.settleVectors.length,
      observationVectors: packet.observationVectors.length,
      passed: report.passed,
      failed: report.failed,
      failedIds: [...report.settleCases, ...report.observationCases].filter((c) => !c.ok).map((c) => c.caseId),
      reportBytes: Buffer.byteLength(reportText, "utf8"),
      reportSha256: sha(reportText),
    },
    null,
    2,
  ) + "\n",
);
process.exitCode = report.failed === 0 ? 0 : 1;
