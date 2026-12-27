#!/usr/bin/env node
/**
 * x402-resign-evidence-v03-sync.mjs — guards the frozen
 * CG-X402-RESIGN-EVIDENCE/1 v0.3 packet and proves the Node and Python legs
 * print byte-identical canonical reports over its 28 vectors.
 *
 * Checks:
 *   packet_digest   normalized packet bytes digest to the frozen pin
 *   packet_shape    identity, 28 named vectors, 11 rules, 7 precedence rules,
 *                   named canonicalization and pinned near scope
 *   runtime_parity  Node and Python exit 0, print identical bytes, 28/28
 *
 * Usage:
 *   node scripts/x402-resign-evidence-v03-sync.mjs [--packet <path>] [--json]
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
const DEFAULT_PACKET = join(REPO, "spec", "x402-resign-evidence-v0.3.json");
const NODE_LEG = join(REPO, "packages", "x402", "resign-evidence-v03.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_resign_evidence_v03.py");
const FROZEN_PACKET_SHA256 = "f0afa360b75e4b36f100339d0574653d5be0c47e8ff7d567961d9ff159e79345";
const FROZEN_PACKET_BYTES = 82712;
const FROZEN_REPORT_SHA256 = "838096f2df6a278291bb2a5db270619dbdf2ffbb6d093b8d730abeaf720aa915";
const FROZEN_REPORT_BYTES = 39514;
const EXPECTED_IDS = [
  "same-payload-retry-unknown-hold",
  "result-text-success-is-not-evidence",
  "fresh-signature-absent-short-coverage",
  "fresh-signature-absent-after-coverage-finalized-claim",
  "ghost-failure-result-says-failed-balance-moved",
  "ghost-failure-result-says-failed-rail-success",
  "balance-settled-vs-rail-absent-after-coverage-conflict",
  "rail-landed-failed-result",
  "rail-other-transaction-not-bound",
  "balance-unchanged-is-not-proof-of-never-landed",
  "unknown-coverage-hold-with-wait-observations",
  "rail-duplicate-exact-entries-ambiguous",
  "rail-matching-entry-missing-consensus-timestamp",
  "malformed-attempt-rejected",
  "finality-field-omitted-holds",
  "finality-declared-false-holds",
  "finality-malformed-string-holds",
  "finalized-coverage-without-read-position-holds",
  "read-position-malformed-holds",
  "format-equivalent-mirror-dash-binds-printed",
  "format-equivalent-duplicate-copies-ambiguous",
  "near-entry-one-edit-holds-named",
  "near-entries-multiple-ambiguous",
  "genuinely-different-id-no-near-entry-unlocks",
  "evm-format-equivalent-uppercase-binds-printed",
  "evm-one-digit-different-holds-named",
  "legacy-row-without-hold-cause-grades-unknown-cause",
  "legacy-row-with-explicit-cause-preserved",
];

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
let packetPath = DEFAULT_PACKET;
const pi = args.indexOf("--packet");
if (pi >= 0) {
  if (!args[pi + 1]) {
    process.stderr.write("x402-resign-evidence-v03-sync: --packet needs a path\n");
    process.exit(2);
  }
  packetPath = resolve(args[pi + 1]);
}

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
let packet;
try {
  packet = JSON.parse(readFileSync(packetPath, "utf8"));
} catch (error) {
  process.stderr.write(`x402-resign-evidence-v03-sync: cannot read packet: ${error.message}\n`);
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
    packet.packetId === "x402-resign-evidence-v0.3" &&
    packet.spec === "CG-X402-RESIGN-EVIDENCE/1" &&
    packet.supersedes === "x402-resign-evidence-v0.2" &&
    ids.length === EXPECTED_IDS.length &&
    ids.every((id, i) => id === EXPECTED_IDS[i]) &&
    Array.isArray(packet.precedence) &&
    packet.precedence.length === 7 &&
    Array.isArray(packet.rules) &&
    packet.rules.length === 11 &&
    packet.canonicalization?.id === "cg-x402-txkey-canon/1" &&
    packet.canonicalization?.version === 1 &&
    packet.nearScope?.metric === "levenshtein" &&
    packet.nearScope?.distance === 1 &&
    packet.nearScope?.foldedIntoFormatEquivalence === "cg-x402-txkey-canon/1" &&
    vectors.every(
      (v) =>
        v.expected &&
        typeof v.expected.verdict === "string" &&
        typeof v.expected.action === "string" &&
        (v.expected.holdCause === null || typeof v.expected.holdCause === "string") &&
        typeof v.expected.resignPermitted === "boolean" &&
        typeof v.expected.resultTextIgnored === "boolean" &&
        v.expected.nearScope &&
        Array.isArray(v.expected.nearEntries),
    ) &&
    typeof packet.claimBoundary === "string" &&
    packet.claimBoundary.includes("Caller-supplied money-side evidence only");
  record(
    "packet_shape",
    ok,
    ok
      ? `${ids.length} vectors · 7 precedence rules · 11 rules · named canonicalization and near scope in every view`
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
    report?.packet === "x402-resign-evidence-v0.3" &&
    report?.spec === "CG-X402-RESIGN-EVIDENCE/1" &&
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
  schema: "CG-X402-RESIGN-EVIDENCE-SYNC/1",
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
    `X402-RESIGN-EVIDENCE-V03-SYNC: ${failed === 0 ? "PASS" : "FAIL"} (${checks.length - failed}/${checks.length}) - exit ${failed === 0 ? "0" : "1"}\n`,
  );
}
process.exitCode = failed === 0 ? 0 : 1;
