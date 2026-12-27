#!/usr/bin/env node
/**
 * x402-wallet-send-hold-sync.mjs -- guards the frozen CG-X402-WALLET-SEND/1
 * packet and proves the Node and Python legs print byte-identical canonical
 * reports over its 28 vectors.
 *
 * Checks:
 *   packet_digest   normalized packet bytes digest to the frozen pin
 *   packet_shape    identity, 28 named vectors, 12 rules, 7 precedence rules,
 *                   pinned check triggers and printed trust scope
 *   runtime_parity  Node and Python exit 0, print identical bytes, 28/28
 *
 * Usage:
 *   node scripts/x402-wallet-send-hold-sync.mjs [--packet <path>] [--json]
 * Exit: 0 all checks agree, 1 a check disagreed, 2 usage/read/error.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const DEFAULT_PACKET = join(REPO, "spec", "x402-wallet-send-hold-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "wallet-send-hold.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_wallet_send_hold.py");
const FROZEN_PACKET_SHA256 = "aa5a38e1011fde4563f0b9d88ac814c6173921a8f3eff469b662906499fd9064";
const FROZEN_PACKET_BYTES = 83731;
const FROZEN_REPORT_SHA256 = "46ef38605aff5c33d4d3cdf1af83257f3728a9c31d26acd21aa88e59df901a52";
const FROZEN_REPORT_BYTES = 38020;
const EXPECTED_IDS = [
  "no-answer-holds-unknown",
  "wallet-says-sent-holds",
  "wallet-answer-unclear-holds",
  "error-code-releases-immediately",
  "error-text-without-code-is-unknown",
  "error-code-empty-is-event-malformed",
  "no-events-awaiting-wallet",
  "negative-answer-one-second-before-wait-holds",
  "negative-answer-at-wait-releases-status-ask",
  "negative-answer-after-wait-releases-refetch",
  "negative-answer-wrong-hash-holds",
  "negative-answer-automatic-trigger-not-release",
  "negative-answer-missing-trigger-holds",
  "early-negative-then-later-negative-releases",
  "sent-after-early-negative-holds",
  "early-negative-then-error-code-releases",
  "pre-record-missing-holds-before-negative-answer",
  "pre-record-after-wallet-ask-holds",
  "policy-missing-is-malformed",
  "attempt-hash-malformed-is-input-invalid",
  "event-before-attempt-is-event-malformed",
  "same-offer-same-key-blocked",
  "same-invoice-other-key-x402-blocked",
  "same-invoice-explicit-owner-repay-allowed",
  "new-offer-same-resource-x402-blocked",
  "new-offer-different-resource-allowed",
  "released-then-new-offer-same-resource-allowed",
  "wrong-then-right-negative-answer-releases",
];

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
let packetPath = DEFAULT_PACKET;
const pi = args.indexOf("--packet");
if (pi >= 0) {
  if (!args[pi + 1]) {
    process.stderr.write("x402-wallet-send-hold-sync: --packet needs a path\n");
    process.exit(2);
  }
  packetPath = resolve(args[pi + 1]);
}

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
let packet;
try {
  packet = JSON.parse(readFileSync(packetPath, "utf8"));
} catch (error) {
  process.stderr.write(`x402-wallet-send-hold-sync: cannot read packet: ${error.message}\n`);
  process.exit(2);
}

const checks = [];
const record = (id, ok, detail) => checks.push({ id, ok, detail });

{
  const normalized = JSON.stringify(packet, null, 2) + "\n";
  const digest = sha256(normalized);
  const bytes = Buffer.byteLength(normalized, "utf8");
  const ok = digest === FROZEN_PACKET_SHA256 && bytes === FROZEN_PACKET_BYTES;
  record(
    "packet_digest",
    ok,
    `${bytes} bytes · sha256 ${digest.slice(0, 16)}${ok ? "" : ` (pinned ${FROZEN_PACKET_BYTES} / ${FROZEN_PACKET_SHA256.slice(0, 16)})`}`,
  );
}

{
  const vectors = Array.isArray(packet.vectors) ? packet.vectors : [];
  const ids = vectors.map((v) => v.id);
  const ok =
    packet.packetId === "x402-wallet-send-hold-v0.1" &&
    packet.spec === "CG-X402-WALLET-SEND/1" &&
    ids.length === EXPECTED_IDS.length &&
    ids.every((id, i) => id === EXPECTED_IDS[i]) &&
    Array.isArray(packet.rules) &&
    packet.rules.length === 12 &&
    Array.isArray(packet.precedence) &&
    packet.precedence.length === 7 &&
    Array.isArray(packet.checkTriggers) &&
    packet.checkTriggers.length === 2 &&
    packet.checkTriggers[0] === "status_ask" &&
    packet.checkTriggers[1] === "refetch" &&
    packet.trustScope?.releaseAuthority === "buyer_wallet" &&
    packet.trustScope?.chainCheck === false &&
    packet.trustScope?.secondNodeCheck === false &&
    packet.trustScope?.restoredWalletCouldFalselyDenySentTransaction === true &&
    vectors.every(
      (v) =>
        v.expected &&
        typeof v.expected.verdict === "string" &&
        typeof v.expected.reservationStatus === "string" &&
        typeof v.expected.newPaymentAllowed === "boolean" &&
        (v.expected.holdCause === null || typeof v.expected.holdCause === "string") &&
        v.expected.check?.automatic === false &&
        Array.isArray(v.expected.check?.triggers) &&
        v.expected.trustScope?.releaseAuthority === "buyer_wallet" &&
        typeof v.expected.boundary === "string",
    ) &&
    typeof packet.claimBoundary === "string" &&
    packet.claimBoundary.includes("Caller-supplied wallet events only");
  record(
    "packet_shape",
    ok,
    ok
      ? `${ids.length} vectors · 12 rules · 7 precedence rules · printed check triggers and trust scope in every view`
      : `unexpected shape: ${ids.join(", ")}`,
  );
}

{
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const nodeRun = spawnSync(process.execPath, [NODE_LEG, "--packet", packetPath], {
    cwd: REPO,
    encoding: "utf8",
    env,
  });
  const pyRun = spawnSync(PYTHON3, [PY_LEG, "--packet", packetPath], {
    cwd: REPO,
    encoding: "utf8",
    env,
  });
  let report = null;
  try {
    report = JSON.parse(nodeRun.stdout);
  } catch {
    report = null;
  }
  const bytesEqual = nodeRun.stdout === pyRun.stdout;
  const reportDigest = sha256(nodeRun.stdout);
  const reportBytes = Buffer.byteLength(nodeRun.stdout, "utf8");
  const ok =
    nodeRun.status === 0 &&
    pyRun.status === 0 &&
    bytesEqual &&
    report?.packet === "x402-wallet-send-hold-v0.1" &&
    report?.spec === "CG-X402-WALLET-SEND/1" &&
    report?.passed === EXPECTED_IDS.length &&
    report?.failed === 0 &&
    reportBytes === FROZEN_REPORT_BYTES &&
    reportDigest === FROZEN_REPORT_SHA256;
  record(
    "runtime_parity",
    ok,
    ok
      ? `${report.passed}/${report.cases.length} vectors · node and python byte-identical (${reportBytes} bytes) · report sha256 ${reportDigest}`
      : `node exit ${nodeRun.status}, python exit ${pyRun.status}, bytesEqual=${bytesEqual}, bytes=${reportBytes}, digest=${reportDigest.slice(0, 16)}, passed=${report?.passed}`,
  );
}

const failed = checks.filter((c) => !c.ok).length;
const summary = {
  schema: "CG-X402-WALLET-SEND-SYNC/1",
  packetPath,
  passed: checks.length - failed,
  failed,
  checks,
};
if (jsonMode) {
  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
} else {
  for (const c of checks) process.stdout.write(`${c.ok ? "PASS" : "FAIL"} ${c.id} ${c.detail}\n`);
  process.stdout.write(
    `X402-WALLET-SEND-HOLD-SYNC: ${failed === 0 ? "PASS" : "FAIL"} (${checks.length - failed}/${checks.length}) - exit ${failed === 0 ? "0" : "1"}\n`,
  );
}
process.exitCode = failed === 0 ? 0 : 1;
