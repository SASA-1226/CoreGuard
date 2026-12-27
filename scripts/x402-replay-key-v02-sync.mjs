#!/usr/bin/env node
/**
 * x402-replay-key-v02-sync.mjs -- guards the frozen CG-X402-REPLAY-KEY/2 packet
 * and proves the Node and Python legs print byte-identical canonical reports
 * over its 36 vectors (23 seller fingerprint-split, 13 bcn-pay audit rows).
 *
 * Checks:
 *   packet_digest   normalized packet bytes digest to the frozen pin
 *   packet_shape    identity, 36 named vectors, 17 rules, 8 precedence rules,
 *                   identity modes, audit path events, pinned scopes and the
 *                   exact #4930 e858720 preimage
 *   runtime_parity  Node and Python exit 0, print identical bytes, 36/36
 *
 * Usage:
 *   node scripts/x402-replay-key-v02-sync.mjs [--packet <path>] [--json]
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
const DEFAULT_PACKET = join(REPO, "spec", "x402-replay-key-v0.2.json");
const NODE_LEG = join(REPO, "packages", "x402", "replay-key-v02.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_replay_key_v02.py");
const FROZEN_PACKET_SHA256 = "983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e";
const FROZEN_PACKET_BYTES = 219412;
const FROZEN_REPORT_SHA256 = "544e86ce861bbb35656e4e4e99dc9773e6cf4fa5bd8bd12d70245e7e33b85195";
const FROZEN_REPORT_BYTES = 128152;
const EXACT_PREIMAGE = '["exact","eip155:84532","0x036cbd53842c5426634e7929541ec2318f3dcf7e","10000","0xabcdef0123456789abcdef0123456789abcdef01","GET","/paid/resource-a"]';
const EXACT_PREIMAGE_SHA256 = "38ae0c19733bb23386be04935851eb0ebedd06da5665eca1306a5a278733c507";
const EXPECTED_IDS = [
  "terms-route-exact-e858720-fingerprint-string",
  "signed-bytes-only-refuses-legitimate-resign",
  "terms-route-allows-legitimate-resign",
  "terms-route-payer-allows-legitimate-resign",
  "terms-route-payer-body-allows-legitimate-resign",
  "terms-route-serves-second-wallet-same-terms",
  "terms-route-payer-conflicts-second-wallet-same-terms",
  "terms-route-payer-body-conflicts-second-wallet-same-terms",
  "signed-bytes-replays-different-terms-same-signature-bytes",
  "terms-route-payer-replays-different-body-same-terms-payer",
  "terms-route-payer-body-conflicts-different-body",
  "signed-bytes-conflicts-different-body",
  "terms-route-payer-checksum-and-lowercase-payer-same",
  "terms-route-payer-base58-payer-case-sensitive",
  "terms-route-amount-string-vs-number-differ",
  "terms-route-payer-header-only-is-not-verified",
  "terms-route-payer-route-change-is-409-request-binding",
  "terms-route-payer-terms-change-is-409-identity-mismatch",
  "ttl-expired-terms-route-stores-new-row",
  "first-use-verified-terms-route-payer-stores-row",
  "unverified-terms-route-payer-cannot-occupy-id",
  "terms-route-amount-boolean-invalid",
  "terms-route-payer-missing-terms-invalid",
  "bcn-audit-refused-rule-refusal-frees-key",
  "bcn-audit-pending-holds-unresolved-key",
  "bcn-audit-failed-unknown-true-stays-sending",
  "bcn-audit-failed-unknown-false-wallet-code-failed-bound",
  "bcn-audit-sent-then-reconciled-sent-settles",
  "bcn-audit-sending-reconciled-failed-releases-still-bound",
  "bcn-audit-noop-checks-write-no-event",
  "bcn-audit-other-events-ignored",
  "bcn-audit-missing-reason-is-malformed",
  "bcn-audit-invalid-time-is-malformed",
  "bcn-audit-hash-chain-fields-not-verified",
  "bcn-audit-refused-after-pending-is-malformed",
  "bcn-audit-reconciled-without-sending-is-malformed",
];

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
let packetPath = DEFAULT_PACKET;
const pi = args.indexOf("--packet");
if (pi >= 0) {
  if (!args[pi + 1]) {
    process.stderr.write("x402-replay-key-v02-sync: --packet needs a path\n");
    process.exit(2);
  }
  packetPath = resolve(args[pi + 1]);
}

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
let packet;
try {
  packet = JSON.parse(readFileSync(packetPath, "utf8"));
} catch (error) {
  process.stderr.write(`x402-replay-key-v02-sync: cannot read packet: ${error.message}\n`);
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
  const sellerCount = sides.filter((s) => s === "seller").length;
  const bcnCount = sides.filter((s) => s === "bcn_audit").length;
  const ss = packet.sellerScope ?? {};
  const as = packet.auditScope ?? {};
  const exact = vectors.find((v) => v.id === "terms-route-exact-e858720-fingerprint-string");
  const exactOk =
    exact?.expected?.termsRoutePreimage === EXACT_PREIMAGE &&
    exact?.expected?.termsRouteFingerprint === EXACT_PREIMAGE_SHA256;
  const ok =
    packet.packetId === "x402-replay-key-v0.2" &&
    packet.spec === "CG-X402-REPLAY-KEY/2" &&
    ids.length === EXPECTED_IDS.length &&
    ids.every((id, i) => id === EXPECTED_IDS[i]) &&
    sellerCount === 23 &&
    bcnCount === 13 &&
    Array.isArray(packet.rules) &&
    packet.rules.length === 17 &&
    Array.isArray(packet.precedence) &&
    packet.precedence.length === 8 &&
    Array.isArray(packet.identityModes) &&
    packet.identityModes.join(",") === "signed_bytes,terms_route,terms_route_payer,terms_route_payer_body" &&
    Array.isArray(packet.auditPathEvents) &&
    packet.auditPathEvents.join(",") === "refused,pending,sent,failed,reconciled" &&
    packet.scope?.offlineOnly === true &&
    packet.scope?.noParticipantCodeRun === true &&
    packet.scope?.realHeldSequence === false &&
    packet.scope?.hashChainVerified === false &&
    packet.source?.v01FrozenUntouched === true &&
    ss.identityKeyIncludesRoute === true &&
    ss.signedBytesQuestion === "who_may_collect_it" &&
    ss.termsRouteQuestion === "same_purchase" &&
    ss.payerMustBeVerified === true &&
    ss.payerHeaderIgnored === true &&
    as.refusedRowStoredWithoutCallerKey === true &&
    as.noopCheckWritesNoEvent === true &&
    as.pollCountRecoverableFromLog === false &&
    as.hashChainVerified === false &&
    as.realHeldSequenceAvailable === false &&
    exactOk &&
    vectors.every(
      (v) =>
        v.expected &&
        (v.side === "seller" || v.side === "bcn_audit") &&
        v.expected.side === v.side &&
        typeof v.expected.verdict === "string" &&
        Array.isArray(v.expected.issues) &&
        v.expected.textIgnored === true &&
        typeof v.expected.boundary === "string" &&
        v.expected.boundary.includes("VERIFIED != SAFE") &&
        (v.side === "seller"
          ? packet.identityModes.includes(v.expected.identityMode) &&
            (v.expected.verdict === "input_invalid" ||
              (typeof v.expected.termsRoutePreimage === "string" &&
                typeof v.expected.termsRouteFingerprint === "string"))
          : v.expected.realHeldSequence === false &&
            v.expected.auditHashChainVerified === false &&
            v.expected.pollCountRecoverableFromLog === false &&
            typeof v.expected.keyState === "string"),
    ) &&
    typeof packet.claimBoundary === "string" &&
    packet.claimBoundary.includes("Offline grader over caller-supplied seller requests/prior rows");
  record(
    "packet_shape",
    ok,
    ok
      ? `${ids.length} vectors (${sellerCount} seller, ${bcnCount} bcn_audit) | 17 rules | 8 precedence rules | exact #4930 preimage pinned`
      : `unexpected shape: vectors=${ids.length}, seller=${sellerCount}, bcn=${bcnCount}, exact=${exactOk}`,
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
    report?.packet === "x402-replay-key-v0.2" &&
    report?.spec === "CG-X402-REPLAY-KEY/2" &&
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
  schema: "CG-X402-REPLAY-KEY-V02-SYNC/1",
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
    `X402-REPLAY-KEY-V02-SYNC: ${failed === 0 ? "PASS" : "FAIL"} (${checks.length - failed}/${checks.length}) - exit ${failed === 0 ? "0" : "1"}\n`,
  );
}
process.exitCode = failed === 0 ? 0 : 1;
