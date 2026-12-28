#!/usr/bin/env node
/**
 * build-x402-auth-state-v02-packet.mjs — writes the frozen v0.2 auth-state packet.
 *
 * v0.2 corrects v0.1: a readable read with no events no longer earns 402 or
 * freshAttemptAllowed on elapsed time alone. It holds unless coverage with a
 * read position is present, or a readable AuthorizationCanceled event crosses
 * the 60-second chain-time boundary.
 *
 * Usage:
 *   node scripts/build-x402-auth-state-v02-packet.mjs [--write]
 */
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BOUNDARY,
  BOUNDARY_TEXT,
  OBSERVATION_WINDOW_SECONDS,
  PACKET_ID,
  SPEC,
  canonicalJson,
  evaluateAuthState,
  runPacket,
} from "../packages/x402/auth-state-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(REPO, "spec", "x402-auth-state-v0.2.json");

const NOW = "2026-12-27T12:00:00Z";
const ATTEMPT = {
  purchaseId: "INV-4293-AUTH-001",
  network: "evm:base-sepolia",
  rail: "evm",
  transactionId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
};
const READ_NODE_A = { node: "cold-node-evm-a", at: "2026-12-27T12:00:00Z" };
const READ_NODE_B = { node: "cold-node-evm-b", at: "2026-12-27T12:00:00Z" };
const READ_NODE_C = { node: "cold-node-evm-c", at: "2026-12-27T12:00:00Z" };
const READ_NODE_D = { node: "cold-node-evm-d", at: "2026-12-27T11:59:00Z" };
const READ_NODE_E = { node: "cold-node-evm-e", at: "2026-12-27T12:00:00Z" };

const vectors = [
  {
    id: "authorization-bit-never-paid",
    description:
      "authorizationState true on a readable read with no AuthorizationUsed event and no coverage proof at 30s: the bit is not payment evidence. Fresh hold: 409, Retry-After 2, cold check named, coverageProven false, never 200. A bare readable absence never earns 402 on elapsed time alone.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:30Z",
    },
  },
  {
    id: "authorization-bit-true-read-absent-without-coverage-holds-at-60s",
    description:
      "Correction to v0.1: authorizationState true on a readable absence at 60s of chain time with no coverage or read position is a hold, not earned 402. Status 503 stuck, freshAttemptAllowed false, not_paid_earned not earned; v0.1 wrongly let this row earn 402.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:00Z",
    },
  },
  {
    id: "authorization-bit-false-event-used-paid",
    description:
      "authorizationState false but AuthorizationUsed is present: event decides, bit does not. Paid 200, bit reading contradicted_by_event, no fresh signing.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: false,
      eventRead: "readable",
      events: [{ type: "AuthorizationUsed", chainTime: "2026-12-27T11:59:10Z" }],
      decisionChainTime: NOW,
    },
  },
  {
    id: "canceled-observation-pending-hold-at-59s",
    description:
      "AuthorizationCanceled 59 seconds of chain time ago, bit still true: observation_pending_hold 409 with Retry-After 2, transaction and network named for a cold check, canStillBePaid false. Never can_still_be_paid; no coverage proof is needed for a cancellation event.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:01Z" }],
      decisionChainTime: NOW,
    },
  },
  {
    id: "canceled-not-paid-earned-at-60s",
    description:
      "AuthorizationCanceled exactly 60 seconds of chain time ago with no coverage proof: the boundary is inclusive, the cancellation event itself proves the window, not-paid is earned with 402 fresh attempt, old authorization can still be paid is false.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:00Z" }],
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-coverage-earns-402",
    description:
      "Readable absence at 60s with self-contained coverage: coverage.sinceChainTime plus coverage.readPosition (node and UTC at inside the window). Proven coverage unlocks not-paid: 402, freshAttemptAllowed true, notPaidBasis covered_readable_absence, bit remains not payment evidence.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      coverage: {
        sinceChainTime: "2026-12-27T11:59:00Z",
        readPosition: READ_NODE_A,
      },
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-evidence-since-and-read-position-earns-402",
    description:
      "Readable absence with authorizationState false at 60s and proven coverage from evidenceSinceChainTime plus a top-level readPosition: 402 fresh attempt, reason no_payment_event_after_window_with_coverage, notPaidBasis covered_readable_absence.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: false,
      eventRead: "readable",
      events: [],
      evidenceSinceChainTime: "2026-12-27T11:59:00Z",
      readPosition: READ_NODE_B,
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-coverage-inside-window-holds",
    description:
      "Readable absence with proven coverage only 30s old: coverage is proven but the 60s chain-time window has not closed, so it stays observation_pending_hold 409 with Retry-After 2 and freshAttemptAllowed false.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: false,
      eventRead: "readable",
      events: [],
      coverage: {
        sinceChainTime: "2026-12-27T11:59:30Z",
        readPosition: READ_NODE_C,
      },
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-read-position-without-since-holds",
    description:
      "Readable absence with a readPosition but no coverage window (no coverage and no evidenceSinceChainTime): the read position alone cannot prove coverage, so the row holds at 409, freshAttemptAllowed false, coverageProven false.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      readPosition: READ_NODE_C,
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-missing-read-position-invalid",
    description:
      "coverage names sinceChainTime without a readPosition: malformed coverage fails closed as invalid_evidence, never 402 and never fresh signing.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      coverage: { sinceChainTime: "2026-12-27T11:59:00Z" },
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-read-position-before-window-invalid",
    description:
      "coverage readPosition.at is before coverage.sinceChainTime: the read position cannot cover the window, so it fails closed as invalid_evidence with reason invalid_read_position.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      coverage: {
        sinceChainTime: "2026-12-27T11:59:30Z",
        readPosition: READ_NODE_D,
      },
      decisionChainTime: NOW,
    },
  },
  {
    id: "readable-absence-with-coverage-missing-since-invalid",
    description:
      "coverage names a readPosition but no sinceChainTime: malformed coverage fails closed as invalid_evidence with reason invalid_coverage.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [],
      coverage: { readPosition: READ_NODE_E },
      decisionChainTime: NOW,
    },
  },
  {
    id: "unreadable-event-holds-409-then-503-in-window",
    description:
      "Event read unreadable 30 seconds ago: never 200. Holds at 409 with Retry-After 2, cold check required.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "unreadable",
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:30Z",
    },
  },
  {
    id: "unreadable-event-holds-503-when-stuck",
    description:
      "Event read unreadable 60 seconds ago: the same hold escalates to 503 payment unresolved, no Retry-After, never 200.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "unreadable",
      decisionChainTime: NOW,
      evidenceSinceChainTime: "2026-12-27T11:59:00Z",
    },
  },
  {
    id: "already-paid-before-signing",
    description:
      "alreadyPaid true before any signing call and no contradicting recovery settlement: paid 200, no new signing, source printed beside the value.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: false,
      eventRead: "readable",
      events: [],
      alreadyPaid: true,
      decisionChainTime: NOW,
    },
  },
  {
    id: "recovery-names-settlement",
    description:
      "recovery.settlement settled with no readable event: paid 200 with the settlement name printed beside the result, never inferred from the bit.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "omitted",
      recovery: { settlement: "settled" },
      decisionChainTime: NOW,
    },
  },
  {
    id: "already-paid-vs-recovery-conflict-holds",
    description:
      "alreadyPaid true but recovery.settlement says unresolved: the two server facts disagree, so the row holds at 503 with the conflict named and no fresh signing.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "omitted",
      alreadyPaid: true,
      recovery: { settlement: "unresolved" },
      decisionChainTime: NOW,
    },
  },
  {
    id: "hedera-rail-identity-consumed-at-consensus",
    description:
      "Same canceled-hold rule on Hedera: identityConsumption prints consensus_txid, cancelFreesIdentity false and feesChargedOnConsensus true; the rail never gets a cancel-frees-it row.",
    input: {
      attempt: {
        purchaseId: "INV-4293-AUTH-HEDERA-001",
        network: "hedera:testnet",
        rail: "hedera",
        transactionId: "0.0.1001@1766188800.000000000",
      },
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:30Z" }],
      decisionChainTime: NOW,
    },
  },
  {
    id: "used-and-canceled-events-conflict-holds",
    description:
      "Both AuthorizationUsed and AuthorizationCanceled appear in one readable event set: the events conflict, so the row holds at 503 and never picks a side.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [
        { type: "AuthorizationUsed", chainTime: "2026-12-27T11:59:10Z" },
        { type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:20Z" },
      ],
      decisionChainTime: NOW,
    },
  },
];

const packet = {
  packetId: PACKET_ID,
  spec: SPEC,
  supersedes: "x402-auth-state-v0.1",
  status: "DRAFT_FROZEN_FOR_REVIEW",
  frozenAt: "2026-12-27",
  scope:
    "Seller-side answer grading over caller-supplied chain events, server state, coverage proof, read position and recovery settlement around authorization cancellation. Offline, deterministic, no network, no wallet, no RPC, no settlement. v0.2 corrects the bare readable-absence path: elapsed time alone never earns 402 or freshAttemptAllowed.",
  claimBoundary: BOUNDARY,
  observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
  boundary: BOUNDARY_TEXT,
  rules: [
    "Event decides, bit does not: authorizationState true is never paid, false is never reason to sign again; a readable AuthorizationUsed event is paid even when the bit is false.",
    "AuthorizationCanceled inside 60 seconds of chain time is observation_pending_hold: 409 with Retry-After 2, network and transaction named for a cold check, canStillBePaid false, never can_still_be_paid.",
    "AuthorizationCanceled at 60 seconds of chain time (inclusive) earns not-paid: 402 with freshAttemptAllowed true, oldAuthorizationCanStillBePaid false, notPaidBasis canceled_event_past_window. The readable cancellation event itself proves the window; coverage is not required for that row.",
    "A readable read with no AuthorizationUsed or AuthorizationCanceled events never earns 402 or freshAttemptAllowed on elapsed time alone. Without proven coverage it stays a hold at any elapsed time: 409 with Retry-After 2 while elapsed < 60, 503 stuck once elapsed >= 60; freshAttemptAllowed stays false.",
    "Proven coverage is caller-supplied coverage {sinceChainTime, readPosition {node, at}} or evidenceSinceChainTime plus a top-level readPosition {node, at}. readPosition requires non-empty node and UTC at with since <= at <= decision; malformed coverage/readPosition is invalid_evidence. A readPosition without a window stays unproven. With proven coverage, readable absence at 60 seconds of chain time (inclusive) earns 402 with freshAttemptAllowed true and notPaidBasis covered_readable_absence; inside 60 seconds it still holds at 409.",
    "Unreadable event never answers 200: 409 while the read is fresh, 503 payment unresolved once stuck.",
    "alreadyPaid is server state; recovery.settlement is named beside the result. Both present and disagreeing holds at 503. recovery.settlement landed_failed holds its named 402 path only outside the readable branch.",
    "Identity consumption prints per rail: Hedera consensus txid is spent permanently with fees charged even when nothing moved (cancelFreesIdentity false); EVM is authorization_nonce.",
    "Chain time is caller-supplied; wall clock is never used. No row emits can_still_be_paid; every row prints trustScope.",
  ],
  vectors: vectors.map((v) => ({
    ...v,
    expected: evaluateAuthState(v.input, v.id),
  })),
};

const text = JSON.stringify(packet, null, 2) + "\n";
if (process.argv.includes("--write")) writeFileSync(OUT, text, "utf8");
const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const report = runPacket(packet);
const reportText = canonicalJson(report) + "\n";
process.stdout.write(
  JSON.stringify(
    {
      packetPath: OUT,
      packetBytes: Buffer.byteLength(text, "utf8"),
      packetSha256: sha(text),
      vectors: packet.vectors.length,
      passed: report.passed,
      failed: report.failed,
      reportBytes: Buffer.byteLength(reportText, "utf8"),
      reportSha256: sha(reportText),
      summary: report.summary,
    },
    null,
    2,
  ) + "\n",
);
process.exitCode = report.failed === 0 ? 0 : 1;
