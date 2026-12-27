#!/usr/bin/env node
/**
 * build-x402-resign-evidence-v04-packet.mjs — regenerates the frozen v0.4
 * packet from the frozen v0.3 packet plus two new vectors, then prints the
 * bytes, digest and canonical report digest.
 *
 * Usage:
 *   node scripts/build-x402-resign-evidence-v04-packet.mjs [--write]
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  PACKET_ID,
  SEARCH_KEY_DIGEST,
  canonicalJson,
  evaluateResignEvidence,
  runPacket,
} from "../packages/x402/resign-evidence-v04.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const V03_PATH = join(REPO, "spec", "x402-resign-evidence-v0.3.json");
const V04_PATH = join(REPO, "spec", "x402-resign-evidence-v0.4.json");

const packet = JSON.parse(readFileSync(V03_PATH, "utf8"));
packet.packetId = PACKET_ID;
packet.supersedes = "x402-resign-evidence-v0.3";
packet.claimBoundary =
  "Caller-supplied money-side evidence only. No network, no signer, no facilitator, no mirror-node call, no settlement and no finality claim. A result message is never evidence. finality is a caller-supplied claim, not a verifier-established fact. Near-entry ids are printed to the party who supplied the search key only. The public summary prints a searched-key digest per denominator group, never the raw search key. VERIFIED != SAFE; PASS != SAFE.";
packet.searchedKeyDigest = { ...SEARCH_KEY_DIGEST };
packet.precedence = [
  ...packet.precedence,
  "8. Searched-key denominator: every near/absence row prints sha256(domainSeparator + raw transactionId); the public summary groups absence claims by that digest and prints near/absence per group; the raw key never enters the summary.",
  "9. Fold counterfactual: the same pinned near scope is measured on raw and canonical keys; branch movement is printed per row and counted in the summary; identity binding is unchanged.",
];
packet.rules = [
  ...packet.rules,
  "Every row that reached the rail search prints searchedKeyDigest = lowercase hex sha256 over utf8(\"cg-x402-searched-key-digest/1\\u0000\" + raw transactionId). The public summary groups absence claims by that digest so a stranger can recompute the ratio without seeing the raw key.",
  "For every near/absence row, foldCounterfactual measures the pinned near scope on the raw key against raw entries and on the cg-x402-txkey-canon/1 canonical key against canonical entries, prints both counts and branch names, and flags whether the folded search would move the row between near and absence branches. Identity binding is unchanged.",
];

const ATTEMPT = {
  purchaseId: "INV-4293-FOLD-001",
  network: "hedera:testnet",
  asset: "0.0.7208",
  payer: "0.0.1001",
  amount: "4000",
  transactionId: "0.0.1001@1766188800.000000000",
  validStartTimestamp: "1766188800.000000000",
  validDurationSeconds: "120",
};
const LOOKUP = {
  coveredThroughConsensusTimestamp: "1766188920.000000001",
  finalized: true,
  readPosition: { node: "hedera:mirror:testnet", at: "2026-12-23T10:11:00Z" },
};

const newVectors = [
  {
    id: "raw-absence-folded-key-finds-near",
    description:
      "Raw key is canonical; a rail entry one digit away in mirror-dash spelling is not near on the raw key, so the row reaches absence and unlocks. Under the folded key the same entry is one edit away (near_entry_present): the counterfactual prints that the fold would move the row from absence to near, and the searched-key digest prints beside the claim.",
    input: {
      attempt: { ...ATTEMPT },
      rail: {
        transactions: [
          {
            transactionId: "0.0.1001-1766188800-000000001",
            consensusTimestamp: "1766188805.123456789",
            result: "SUCCESS",
          },
        ],
        lookup: { ...LOOKUP },
      },
    },
  },
  {
    id: "near-row-folded-key-moves-to-absence",
    description:
      "Raw key is mirror-dash spelling; a rail entry one edit away (non-digit tail) is near on the raw key, so the row holds named. The entry does not match the fold regex, so under the canonical key it is three edits away and the folded branch would reach absence and unlock. The fold counterfactual prints the movement in the other direction and the searched-key digest prints beside it.",
    input: {
      attempt: { ...ATTEMPT, transactionId: "0.0.1001-1766188800-000000000" },
      rail: {
        transactions: [
          {
            transactionId: "0.0.1001-1766188800-00000000X",
            consensusTimestamp: "1766188805.123456789",
            result: "SUCCESS",
          },
        ],
        lookup: { ...LOOKUP },
      },
    },
  },
];

packet.vectors = [...packet.vectors, ...newVectors].map((vector) => ({
  ...vector,
  expected: evaluateResignEvidence(vector.input, vector.id),
}));

const text = JSON.stringify(packet, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(V04_PATH, text, "utf8");
const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const report = runPacket(packet);
const reportText = canonicalJson(report) + "\n";
process.stdout.write(
  JSON.stringify(
    {
      packetPath: V04_PATH,
      packetBytes: Buffer.byteLength(text, "utf8"),
      packetSha256: sha(text),
      vectors: packet.vectors.length,
      passed: report.passed,
      failed: report.failed,
      reportBytes: Buffer.byteLength(reportText, "utf8"),
      reportSha256: sha(reportText),
      branchSummary: report.branchSummary,
    },
    null,
    2,
  ) + "\n",
);
process.exitCode = report.failed === 0 ? 0 : 1;
