#!/usr/bin/env node
/**
 * build-x402-auth-state-packet.mjs — writes the frozen v0.1 auth-state packet.
 *
 * Usage:
 *   node scripts/build-x402-auth-state-packet.mjs [--write]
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
} from "../packages/x402/auth-state.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(REPO, "spec", "x402-auth-state-v0.1.json");

const NOW = "2026-12-27T12:00:00Z";
const ATTEMPT = {
  purchaseId: "INV-4293-AUTH-001",
  network: "evm:base-sepolia",
  rail: "evm",
  transactionId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
};

const vectors = [
  {
    id: "authorization-bit-never-paid",
    description:
      "authorizationState true on a readable read with no AuthorizationUsed event: the bit is not payment evidence. Fresh hold: 409, Retry-After 2, cold check named, never 200. At 60s of chain time readable absence earns not-paid (402 fresh attempt).",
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
    id: "authorization-bit-true-read-absent-invalid-ready",
    description:
      "authorizationState true after a readable absence at 60s: still never paid, but not-paid is earned; 402 with freshAttemptAllowed true.",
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
      "AuthorizationCanceled 59 seconds of chain time ago, bit still true: observation_pending_hold 409 with Retry-After 2, transaction and network named for a cold check, canStillBePaid false. Never can_still_be_paid.",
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
      "AuthorizationCanceled exactly 60 seconds of chain time ago: the boundary is inclusive, not-paid is earned, 402 fresh attempt is defensible, old authorization can still be paid is false.",
    input: {
      attempt: { ...ATTEMPT },
      authorizationState: true,
      eventRead: "readable",
      events: [{ type: "AuthorizationCanceled", chainTime: "2026-12-27T11:59:00Z" }],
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
  status: "DRAFT_FROZEN_FOR_REVIEW",
  frozenAt: "2026-12-27",
  scope:
    "Seller-side answer grading over caller-supplied chain events, server state and recovery settlement around authorization cancellation. Offline, deterministic, no network, no wallet, no RPC, no settlement.",
  claimBoundary: BOUNDARY,
  observationWindowSeconds: OBSERVATION_WINDOW_SECONDS,
  boundary: BOUNDARY_TEXT,
  rules: [
    "Event decides, bit does not: authorizationState true is never paid, false is never reason to sign again; a readable AuthorizationUsed event is paid even when the bit is false.",
    "AuthorizationCanceled inside 60 seconds of chain time is observation_pending_hold: 409 with Retry-After 2, network and transaction named for a cold check, canStillBePaid false, never can_still_be_paid.",
    "At 60 seconds of chain time (inclusive) not-paid is earned: 402 with freshAttemptAllowed true and oldAuthorizationCanStillBePaid false.",
    "Unreadable event never answers 200: 409 while the read is fresh, 503 payment unresolved once stuck.",
    "alreadyPaid is server state; recovery.settlement is named beside the result. Both present and disagreeing holds at 503.",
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
