#!/usr/bin/env node
/**
 * x402-replay-key-sync.mjs -- guards the frozen CG-X402-REPLAY-KEY/1 packet
 * and proves the Node and Python legs print byte-identical canonical reports
 * over its 34 vectors (21 caller, 13 seller).
 *
 * Checks:
 *   packet_digest   normalized packet bytes digest to the frozen pin
 *   packet_shape    identity, 34 named vectors, 15 rules, 8 precedence rules,
 *                   pinned scopes and vector sides
 *   runtime_parity  Node and Python exit 0, print identical bytes, 34/34
 *
 * Usage:
 *   node scripts/x402-replay-key-sync.mjs [--packet <path>] [--json]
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
const DEFAULT_PACKET = join(REPO, "spec", "x402-replay-key-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "replay-key.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_replay_key.py");
const FROZEN_PACKET_SHA256 = "80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651";
const FROZEN_PACKET_BYTES = 105181;
const FROZEN_REPORT_SHA256 = "ced8118cc78eb59f623f9f93686d08e28afeebfa19407f9a30ebecf7653004fb";
const FROZEN_REPORT_BYTES = 57896;
const EXPECTED_IDS = [
  "pre-auth-limit-refusal-frees-key",
  "pre-auth-unknown-recipient-refusal-frees-key-fresh",
  "empty-events-key-free",
  "refusal-then-same-key-binds-and-sends",
  "post-auth-refusal-keeps-key-bound",
  "policy-named-refusal-after-authorization-keeps-key-bound",
  "post-auth-refusal-fresh-key-blocked",
  "wallet-error-fails-record-keeps-key-bound",
  "wallet-error-then-fresh-key-can-pay",
  "wallet-error-text-without-code-is-unknown-send",
  "no-answer-stays-sending-counts-reconciles",
  "no-answer-fresh-key-blocked",
  "broadcast-without-bound-key-is-malformed",
  "authorization-without-bound-key-is-malformed",
  "refusal-missing-authorization-exists-is-malformed",
  "accepted-holds-key-and-replays-state",
  "settled-duplicate-returns-stored-state",
  "settled-fresh-key-can-start-new-payment",
  "sending-reconcile-found-settles",
  "reconcile-not-found-after-wait-fails-key-stays-bound",
  "reconcile-found-after-post-auth-refusal-settles",
  "request-bound-replay-same-request-returns-stored",
  "request-bound-same-id-different-signature-bytes-is-409",
  "request-bound-same-id-different-path-is-409",
  "request-bound-same-id-same-path-different-body-is-409",
  "request-bound-same-id-different-method-is-409",
  "id-only-cache-serves-cached-body-for-different-request",
  "id-only-cache-same-request-is-unbound-hit",
  "ttl-before-expiry-replays",
  "ttl-at-expiry-misses-then-unknown-tx-rejected",
  "first-use-verified-stores-row-after-debit",
  "unverified-payment-cannot-occupy-id",
  "unknown-transaction-check-rate-limited",
  "unknown-transaction-check-under-limit-rejected",
];

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
let packetPath = DEFAULT_PACKET;
const pi = args.indexOf("--packet");
if (pi >= 0) {
  if (!args[pi + 1]) {
    process.stderr.write("x402-replay-key-sync: --packet needs a path\n");
    process.exit(2);
  }
  packetPath = resolve(args[pi + 1]);
}

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
let packet;
try {
  packet = JSON.parse(readFileSync(packetPath, "utf8"));
} catch (error) {
  process.stderr.write(`x402-replay-key-sync: cannot read packet: ${error.message}\n`);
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
    `${bytes} bytes | sha256 ${digest.slice(0, 16)}${ok ? "" : ` (pinned ${FROZEN_PACKET_BYTES} / ${FROZEN_PACKET_SHA256.slice(0, 16)})`}`,
  );
}

{
  const vectors = Array.isArray(packet.vectors) ? packet.vectors : [];
  const ids = vectors.map((v) => v.id);
  const sides = vectors.map((v) => v.side);
  const callerCount = sides.filter((s) => s === "caller").length;
  const sellerCount = sides.filter((s) => s === "seller").length;
  const ks = packet.keyScope ?? {};
  const ss = packet.sellerScope ?? {};
  const ok =
    packet.packetId === "x402-replay-key-v0.1" &&
    packet.spec === "CG-X402-REPLAY-KEY/1" &&
    ids.length === EXPECTED_IDS.length &&
    ids.every((id, i) => id === EXPECTED_IDS[i]) &&
    callerCount === 21 &&
    sellerCount === 13 &&
    Array.isArray(packet.rules) &&
    packet.rules.length === 15 &&
    Array.isArray(packet.precedence) &&
    packet.precedence.length === 8 &&
    Array.isArray(packet.callerEventKinds) &&
    packet.callerEventKinds.length === 7 &&
    Array.isArray(packet.cacheModes) &&
    packet.cacheModes.join(",") === "request_bound,payment_id_only" &&
    Array.isArray(packet.verifications) &&
    packet.verifications.join(",") === "verified,unknown_transaction,invalid" &&
    ks.namespace === "one_owner_one_agent_local_db" &&
    ks.requestKeySentToSeller === false &&
    ks.sharedNamespaceExhaustion === false &&
    ss.payerIdentity === "bound_to_proof" &&
    ss.replayPathRecoversSigner === false &&
    ss.idNamespace === "paid_transaction_plus_caller_id" &&
    ss.rowWrittenAfterVerifiedAndDebited === true &&
    vectors.every(
      (v) =>
        v.expected &&
        (v.side === "caller" || v.side === "seller") &&
        v.expected.side === v.side &&
        typeof v.expected.verdict === "string" &&
        Array.isArray(v.expected.issues) &&
        v.expected.textIgnored === true &&
        typeof v.expected.boundary === "string" &&
        v.expected.sellerScope?.payerIdentity === "bound_to_proof" &&
        v.expected.keyScope?.requestKeySentToSeller === false &&
        (v.side === "caller" ? typeof v.expected.keyState === "string" : v.expected.cacheMode === "request_bound" || v.expected.cacheMode === "payment_id_only"),
    ) &&
    typeof packet.claimBoundary === "string" &&
    packet.claimBoundary.includes("Caller-supplied lifecycle events and one supplied seller request/prior row");
  record(
    "packet_shape",
    ok,
    ok
      ? `${ids.length} vectors (${callerCount} caller, ${sellerCount} seller) | 15 rules | 8 precedence rules | printed keyScope and sellerScope`
      : `unexpected shape: vectors=${ids.length}, caller=${callerCount}, seller=${sellerCount}`,
  );
}

{
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const nodeRun = spawnSync(process.execPath, [NODE_LEG, "--packet", packetPath], { cwd: REPO, encoding: "utf8", env });
  const pyRun = spawnSync(PYTHON3, [PY_LEG, "--packet", packetPath], { cwd: REPO, encoding: "utf8", env });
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
    report?.packet === "x402-replay-key-v0.1" &&
    report?.spec === "CG-X402-REPLAY-KEY/1" &&
    report?.passed === EXPECTED_IDS.length &&
    report?.failed === 0 &&
    reportBytes === FROZEN_REPORT_BYTES &&
    reportDigest === FROZEN_REPORT_SHA256;
  record(
    "runtime_parity",
    ok,
    ok
      ? `${report.passed}/${report.cases.length} vectors | node and python byte-identical (${reportBytes} bytes) | report sha256 ${reportDigest}`
      : `node exit ${nodeRun.status}, python exit ${pyRun.status}, bytesEqual=${bytesEqual}, bytes=${reportBytes}, digest=${reportDigest.slice(0, 16)}, passed=${report?.passed}`,
  );
}

const failed = checks.filter((c) => !c.ok).length;
const summary = {
  schema: "CG-X402-REPLAY-KEY-SYNC/1",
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
    `X402-REPLAY-KEY-SYNC: ${failed === 0 ? "PASS" : "FAIL"} (${checks.length - failed}/${checks.length}) - exit ${failed === 0 ? "0" : "1"}\n`,
  );
}
process.exitCode = failed === 0 ? 0 : 1;
