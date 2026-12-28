#!/usr/bin/env node
/**
 * build-x402-settlement-reference-v03-hardening-packet.mjs — writes the
 * hardening packet for the two seams minia2auk found in
 * packages/x402/settlement-reference-v03.mjs (PR #4913 comment 8135501474):
 *
 *   1. a bare CAIP-2 prefix ("solana:", "eip155:") reached the family branch
 *      and graded typed; a known family now needs a non-empty reference.
 *   2. a settlement_pending envelope with an empty transaction graded pending;
 *      the §9 MUST is now in scope and such an envelope holds malformed.
 *      Follow-up (PR #4913 comment 8151430825): a whitespace-only transaction
 *      is blank too, so a pending envelope around " " without a reference also
 *      holds malformed instead of grading unknown with hold false.
 *
 * The frozen 62-row v0.3 packet is NOT touched. Its bytes, report bytes and
 * report digest stay pinned because neither fix changes a row it contains.
 * This packet is additive and carries its own rows and its own digest.
 *
 * Usage:
 *   node scripts/build-x402-settlement-reference-v03-hardening-packet.mjs [--write]
 */
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  SPEC,
  canonicalJson,
  gradeSettleResponse,
  runPacket,
} from "../packages/x402/settlement-reference-v03.mjs";
import { writeFileSync } from "node:fs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_PATH = join(REPO, "spec", "x402-settlement-reference-v0.3-hardening.json");

const SOLANA_MAINNET = "solana:mainnet";
const SOLANA_88 = "5".repeat(88); // decodes to exactly 64 bytes
const EVM_HASH = "0x" + "1".repeat(64);

const settle = (response, extra = {}) => ({ response, ...extra });

const vectors = [
  {
    id: "solana-empty-caip2-reference-malformed",
    description:
      "network 'solana:' is a bare prefix, not a network. It used to enter the solana family branch and grade typed; a known family now needs a non-empty CAIP-2 reference, so the envelope holds malformed.",
    input: settle({
      success: true,
      transaction: SOLANA_88,
      network: "solana:",
      reference: { type: "tx_hash", value: SOLANA_88 },
    }),
  },
  {
    id: "eip155-empty-caip2-reference-malformed",
    description:
      "The same seam on the EVM family: network 'eip155:' with a canonical 0x64 hash graded typed through the family branch. Holds malformed now.",
    input: settle({
      success: true,
      transaction: EVM_HASH,
      network: "eip155:",
      reference: { type: "tx_hash", value: EVM_HASH },
    }),
  },
  {
    id: "hedera-empty-caip2-reference-malformed",
    description:
      "Family completeness: 'hedera:' carries no network reference either, so a mirror-node id beside it holds malformed rather than typed.",
    input: settle({
      success: true,
      transaction: "0.0.1001-1766188800-000000000",
      network: "hedera:",
      reference: { type: "tx_hash", value: "0.0.1001-1766188800-000000000" },
    }),
  },
  {
    id: "solana-caip2-reference-with-space-malformed",
    description:
      "A CAIP-2 reference is one non-empty segment: 'solana:main net' is not solana mainnet, and whitespace in the reference holds malformed.",
    input: settle({
      success: true,
      transaction: SOLANA_88,
      network: "solana:main net",
      reference: { type: "tx_hash", value: SOLANA_88 },
    }),
  },
  {
    id: "solana-caip2-second-colon-malformed",
    description:
      "A second colon makes the reference ambiguous: 'solana:mainnet:extra' holds malformed instead of grading against the first segment.",
    input: settle({
      success: true,
      transaction: SOLANA_88,
      network: "solana:mainnet:extra",
      reference: { type: "tx_hash", value: SOLANA_88 },
    }),
  },
  {
    id: "commitment-empty-caip2-reference-malformed",
    description:
      "The network rule is not tx_hash-only: a commitment whose value matches its scheme pattern still holds malformed when the network reference is empty, so a malformed network never types on any reference type.",
    input: settle(
      {
        success: true,
        transaction: "deadbeef",
        network: "eip155:",
        reference: { type: "commitment", value: "deadbeef", scheme: "hex8" },
      },
      { knownSchemes: { hex8: "^[0-9a-f]{8}$" } },
    ),
  },
  {
    id: "settlement-pending-empty-transaction-malformed",
    description:
      "Section 9 says a settlement_pending response must carry a non-empty transaction. Pending beside an empty transaction used to grade pending with hold false; it holds malformed now.",
    input: settle({
      success: false,
      errorReason: "settlement_pending",
      transaction: "",
      network: "solana:mainnet",
      reference: { type: "tx_hash", value: SOLANA_88 },
    }),
  },
  {
    id: "settlement-pending-whitespace-transaction-malformed",
    description:
      "Follow-up from PR #4913 comment 8151430825: a whitespace-only transaction (' ') is non-empty to a strict comparison, so a pending envelope with no reference used to fall through and grade unknown with hold false. A blank transaction is not a carried transaction; it holds malformed now.",
    input: settle({
      success: false,
      errorReason: "settlement_pending",
      transaction: " ",
      network: "solana:mainnet",
    }),
  },
  {
    id: "settlement-pending-with-transaction-stays-pending",
    description:
      "Control on the other side of the MUST: a settlement_pending envelope that does carry a transaction still grades pending, non-terminal, not actionable and not held. Only the empty envelope is malformed.",
    input: settle({
      success: false,
      errorReason: "settlement_pending",
      transaction: SOLANA_88,
      network: SOLANA_MAINNET,
      reference: { type: "tx_hash", value: SOLANA_88 },
    }),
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

const packet = {
  packetId: "x402-settlement-reference-v0.3-hardening",
  spec: SPEC,
  extends: "x402-settlement-reference-v0.3",
  scope:
    "Additive hardening rows for two seams found in the v0.3 settlement-reference grader at PR #4913 comment 8135501474: (1) a bare CAIP-2 prefix (\"solana:\", \"eip155:\", \"hedera:\") reached the family branch and graded typed, and a known family now requires a non-empty CAIP-2 reference; (2) a settlement_pending envelope with an empty transaction graded pending, and section 9's non-empty-transaction MUST is now in scope, so that envelope holds malformed. The frozen 62-row v0.3 packet is untouched: neither fix changes a row it contains, and its bytes and report digest stay pinned.",
  source: {
    pr: "https://github.com/x402-foundation/x402/pull/4913",
    commit: "e3dc7aaa",
    reviewerComment: "8135501474",
    basePacket: "spec/x402-settlement-reference-v0.3.json",
    basePacketFrozen: true,
  },
  claimBoundary: CLAIM_BOUNDARY,
  rules: [
    "A CAIP-2 network in a family this grader knows (eip155, solana, hedera) must carry a non-empty reference: no bare prefix, no whitespace, no second colon. A known family with an invalid reference holds malformed for every reference type, so a malformed network can never reach a canonical-form branch and grade typed.",
    "Section 9 envelope MUSTs are in scope: a settlement_pending SettleResponse must carry a non-empty transaction. Pending beside an empty or whitespace-only transaction holds malformed (hold true, actionable false) instead of grading pending; a pending envelope that carries a transaction still grades pending and stays non-terminal.",
    "Neither rule normalizes or repairs anything: the value and the network are graded as sent, and a refusal never becomes a payment decision.",
  ],
  canonicalForms: {
    network:
      "^(eip155|solana|hedera):[^\\s:]+$ for the families this grader knows; bare prefix, whitespace, second colon hold malformed as network_reference_invalid",
    tx_hash: "unchanged from v0.3 (see spec/x402-settlement-reference-v0.3.json)",
  },
  settleVectors: vectors.map((v) => ({ ...v, expect: summarizeSettle(gradeSettleResponse(v.input)) })),
  observationVectors: [],
};

const text = JSON.stringify(packet, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(OUT_PATH, text, "utf8");
const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const report = runPacket(packet);
const reportText = canonicalJson(report) + "\n";
process.stdout.write(
  JSON.stringify(
    {
      packetPath: OUT_PATH,
      packetBytes: Buffer.byteLength(text, "utf8"),
      packetSha256: sha(text),
      settleVectors: packet.settleVectors.length,
      passed: report.passed,
      failed: report.failed,
      failedIds: report.settleCases.filter((c) => !c.ok).map((c) => c.caseId),
      reportBytes: Buffer.byteLength(reportText, "utf8"),
      reportSha256: sha(reportText),
    },
    null,
    2,
  ) + "\n",
);
process.exitCode = report.failed === 0 ? 0 : 1;
