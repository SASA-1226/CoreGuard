#!/usr/bin/env node
/**
 * build-x402-settlement-reference-v02-packet.mjs — writes the frozen v0.2
 * settlement-reference packet from the frozen v0.1 packet plus the Hedera
 * canonical form rows named in x402 issue #4891 comment 8120179014.
 *
 * Usage:
 *   node scripts/build-x402-settlement-reference-v02-packet.mjs [--write]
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
} from "../packages/x402/settlement-reference-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const V01_PATH = join(REPO, "spec", "x402-settlement-reference-v0.1.json");
const V02_PATH = join(REPO, "spec", "x402-settlement-reference-v0.2.json");

const H = "0.0.1001-1766188800-000000000";
const H2 = "0.0.1001-1766188800-000000001";
const H_SDK = "0.0.1001@1766188800.000000000";
const H_LONG = "0.0.1001-1766188800-0000000000";
const NET = "hedera:testnet";

const packet = JSON.parse(readFileSync(V01_PATH, "utf8"));
packet.packetId = PACKET_ID;
packet.spec = SPEC;
packet.supersedes = "x402-settlement-reference-v0.1";
packet.scope =
  "Executable form of the x402 v2 §5.3.3 settlement-reference rules (PR #4913, issue #4891) plus the append-only observation record that reads a reference. v0.2 adds the Hedera mirror-node transaction id as the canonical tx_hash form and the January rows named in comment 8120179014. Offline and deterministic.";
packet.claimBoundary = CLAIM_BOUNDARY;
packet.canonicalForms = {
  tx_hash: {
    "eip155:*": "^0x[0-9a-f]{64}$ (evm-txhash-0x64hex-lowercase)",
    "solana:*": "^[1-9A-HJ-NP-Za-km-z]{64,88}$ (solana-signature-base58)",
    "hedera:*": "^[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]{1,19}-[0-9]{1,9}$ (hedera-txid-mirror-dashes; the SDK @/. spelling holds malformed)",
    other: "unknown: canonical form undefined for this network",
  },
  commitment: packet.canonicalForms.commitment,
  clearing_digest: packet.canonicalForms.clearing_digest,
  psp_reference: packet.canonicalForms.psp_reference,
  none: packet.canonicalForms.none,
};
packet.rules = [
  ...packet.rules,
  "Hedera tx_hash canonical form is the mirror node transaction id payer-seconds-nanos with dashes (pattern ^[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]{1,19}-[0-9]{1,9}$). The SDK @/. spelling is not canonical on the wire and holds malformed; nothing is repaired into shape. The record can be re-checked cold against the Hedera mirror node with no wallet and no fee, printed beside the value as record: hedera-mirror-node, coldCheck: no_wallet_no_fee.",
];

// v0.2 defines Hedera, so the v0.1 unsupported-network row moves to a network
// that genuinely has no canonical form defined.
const unsupported = packet.settleVectors.find((v) => v.id === "unsupported-network-unknown");
unsupported.description =
  "tx_hash on a network with no defined canonical form (cosmos:cosmoshub-4). Grades unknown rather than guessing a form.";
unsupported.input = {
  response: {
    success: true,
    transaction: "ABCDEF0123456789",
    network: "cosmos:cosmoshub-4",
    reference: { type: "tx_hash", value: "ABCDEF0123456789" },
  },
};

const newSettleVectors = [
  {
    id: "outcome-before-reference",
    description:
      "Hedera settlement_pending with a real typed mirror tx_hash. Outcome stays pending and non-terminal; the handle is typed and checkable, never a success claim. Matches VoiceScapee's outcome-before-reference row.",
    input: {
      response: {
        success: false,
        transaction: H,
        network: NET,
        errorReason: "settlement_pending",
        reference: { type: "tx_hash", value: H },
      },
    },
  },
  {
    id: "hedera-txid-mirror-dashes-typed",
    description:
      "Settled Hedera row with the mirror node transaction id on both transaction and typed reference, byte-equal. Typed, checkable, canonical rule hedera-txid-mirror-dashes, cold re-check named with no wallet and no fee.",
    input: {
      response: {
        success: true,
        transaction: H,
        network: NET,
        reference: { type: "tx_hash", value: H },
      },
    },
  },
  {
    id: "typed-reference-empty-transaction-malformed",
    description:
      "Typed tx_hash beside an empty transaction holds malformed (nonempty_type_beside_empty_transaction), distinct from commitment which may sit beside empty. Matches VoiceScapee's typed-reference-empty-transaction-malformed row.",
    input: {
      response: {
        success: true,
        transaction: "",
        network: NET,
        reference: { type: "tx_hash", value: H },
      },
    },
  },
  {
    id: "canonical-accept-or-hold",
    description:
      "SDK @/. spelling of the Hedera transaction id is not the mirror node form. Accept-or-hold keeps it malformed instead of repairing it into shape. Matches VoiceScapee's canonical-accept-or-hold row.",
    input: {
      response: {
        success: true,
        transaction: H_SDK,
        network: NET,
        reference: { type: "tx_hash", value: H_SDK },
      },
    },
  },
  {
    id: "hedera-legacy-typed-disagreement-holds",
    description:
      "Two valid mirror-node spellings travel together and differ by one digit: legacy and typed are each canonical, then compared byte-equal; the row holds malformed and prints both forms. Nothing resolves toward either field.",
    input: {
      response: {
        success: true,
        transaction: H,
        network: NET,
        reference: { type: "tx_hash", value: H2 },
      },
    },
  },
  {
    id: "hedera-network-mismatch-holds",
    description:
      "Response network hedera:testnet disagrees with requirements network hedera:mainnet. Holds as network_mismatch with neither side winning.",
    input: {
      response: {
        success: true,
        transaction: H,
        network: NET,
        reference: { type: "tx_hash", value: H },
      },
      requirements: { network: "hedera:mainnet" },
    },
  },
  {
    id: "hedera-ten-digit-nanos-malformed",
    description:
      "Mirror-shape spelling with ten fraction digits exceeds the mirror transaction id form. Holds malformed as noncanonical_tx_hash; never truncated into a different transaction.",
    input: {
      response: {
        success: true,
        transaction: H_LONG,
        network: NET,
        reference: { type: "tx_hash", value: H_LONG },
      },
    },
  },
];

const newObservationVectors = [
  {
    id: "observation-appends-never-licenses",
    description:
      "Hedera observation: a prior PENDING entry survives beside the appended VERIFIED receipt entry; reference, network and position sit together; licensesFreshPayment is false in both entries. Matches VoiceScapee's observation-appends-never-licenses row.",
    input: {
      reference: { type: "tx_hash", value: H },
      network: NET,
      priorObservations: [
        {
          state: "PENDING",
          reason: "no_receipt_yet",
          nextAction: "lookup_same_reference_later_no_retry",
          actionable: false,
          terminal: false,
          licensesFreshPayment: false,
          reference: { type: "tx_hash", value: H },
          network: NET,
          position: null,
        },
      ],
      observation: {
        kind: "receipt",
        position: {
          chainId: NET,
          blockNumber: 123456,
          blockHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          txHash: H,
        },
        anchorBlockHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        receipt: {
          success: true,
          payer: "0.0.1001",
          payee: "0.0.7208",
          amount: "10000000",
          removedLog: false,
        },
        expected: {
          payer: "0.0.1001",
          payee: "0.0.7208",
          amount: "10000000",
        },
      },
    },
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

// Recompute every v0.1 expectation except the moved unsupported-network row,
// which must stay unknown on cosmos.
unsupported.expect = summarizeSettle(gradeSettleResponse(unsupported.input));
packet.settleVectors = [
  ...packet.settleVectors,
  ...newSettleVectors.map((v) => ({ ...v, expect: summarizeSettle(gradeSettleResponse(v.input)) })),
];
packet.observationVectors = [
  ...packet.observationVectors,
  ...newObservationVectors.map((v) => ({
    ...v,
    expect: summarizeObservation(recordObservation(v.input)),
  })),
];

const text = JSON.stringify(packet, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(V02_PATH, text, "utf8");
const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const report = runPacket(packet);
const reportText = canonicalJson(report) + "\n";
process.stdout.write(
  JSON.stringify(
    {
      packetPath: V02_PATH,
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
