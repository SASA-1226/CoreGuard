#!/usr/bin/env node
/**
 * x402-settlement-reference-v03-sync.mjs — guards the frozen v0.3
 * settlement-reference packet and proves v0.1 and v0.2 stay frozen with
 * their own modules.
 *
 * Checks:
 *   packet_digest    v0.3 packet bytes digest to the frozen pin
 *   packet_shape     identity, 49 settle + 13 observation vectors, Solana
 *                    64-byte base58 decoded form, rule 7 seam rows
 *   v03_runtime      v0.3 module exit 0, 62/62, pinned report digest
 *   v02_baseline     v0.2 packet pin, v0.2 module still 52/52 and digest
 *   v01_baseline     v0.1 packet pin, v0.1 module still 44/44 and digest
 *
 * Usage: node scripts/x402-settlement-reference-v03-sync.mjs [--json]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const V03_PACKET = join(REPO, "spec", "x402-settlement-reference-v0.3.json");
const V02_PACKET = join(REPO, "spec", "x402-settlement-reference-v0.2.json");
const V01_PACKET = join(REPO, "spec", "x402-settlement-reference-v0.1.json");
const V03_LEG = join(REPO, "packages", "x402", "settlement-reference-v03.mjs");
const V02_LEG = join(REPO, "packages", "x402", "settlement-reference-v02.mjs");
const V01_LEG = join(REPO, "packages", "x402", "settlement-reference.mjs");
const PINS = {
  v03PacketBytes: 70669,
  v03PacketSha256: "7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57",
  v03ReportBytes: 19891,
  v03ReportSha256: "e63bf250c65333e9ff876631082d1563c341e69c27493fff1f5a5160f32fa0b5",
  v02PacketBytes: 58421,
  v02PacketSha256: "b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773",
  v02ReportBytes: 16277,
  v02ReportSha256: "6482b0f2e5ee704e9a2a8a6b26519f8ada028b4ec0134b2585ce6e1bd1a5923e",
  v01PacketBytes: 47794,
  v01PacketSha256: "6f5f44347565f074737e6f394aa2b161fa9e66dfff79c15710fed39e30883276",
  v01ReportBytes: 13292,
  v01ReportSha256: "9d98aa25ea12c55c8d046c8a002b3b60fcc047da7e0079ac6dc773c4e6f9166c",
};
const NEW_SETTLE_IDS = [
  "solana-64zero-bytes-base58-typed",
  "solana-leading-zero-byte-short-base58-typed",
  "solana-64char-base58-decodes-short-malformed",
  "solana-89char-base58-decodes-65bytes-malformed",
  "solana-base58-nonalphabet-malformed",
  "recognized-binding-without-canonical-form-unknown",
  "recognized-binding-without-canonical-form-empty-transaction-unknown",
  "recognized-network-without-canonical-form-unknown",
  "recognized-network-family-without-canonical-form-unknown",
  "commitment-known-scheme-pattern-typed",
];

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const checks = [];
const record = (id, ok, detail) => checks.push({ id, ok, detail });
const readBytes = (path) => {
  const raw = readFileSync(path);
  return { bytes: raw.length, digest: createHash("sha256").update(raw).digest("hex") };
};
const run = (leg, packet) => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [leg, "--packet", packet], { cwd: REPO, encoding: "utf8", env });
};

let packet;
try {
  packet = JSON.parse(readFileSync(V03_PACKET, "utf8"));
} catch (err) {
  process.stderr.write(`x402-settlement-reference-v03-sync: cannot read v0.3 packet: ${err.message}\n`);
  process.exit(2);
}

{
  const normalized = JSON.stringify(packet, null, 2) + "\n";
  const bytes = Buffer.byteLength(normalized, "utf8");
  const digest = sha256(normalized);
  const ok = bytes === PINS.v03PacketBytes && digest === PINS.v03PacketSha256;
  record("packet_digest", ok, `${bytes} bytes · sha256 ${digest.slice(0, 16)}`);
}

{
  const settleIds = packet.settleVectors.map((v) => v.id);
  const obsIds = packet.observationVectors.map((v) => v.id);
  const rule7 = packet.rules.find((r) => r.startsWith("Missing qualifier")) ?? "";
  const solanaRule = packet.rules.find((r) => r.startsWith("Solana tx_hash canonical form")) ?? "";
  const ok =
    packet.packetId === "x402-settlement-reference-v0.3" &&
    packet.spec === "CG-X402-SETTLEMENT-REFERENCE/1" &&
    packet.supersedes === "x402-settlement-reference-v0.2" &&
    packet.source?.commit === "e3dc7aaa" &&
    packet.source?.priorPacketsFrozen === true &&
    settleIds.length === 49 &&
    obsIds.length === 13 &&
    packet.rules.length === 12 &&
    NEW_SETTLE_IDS.every((id) => settleIds.includes(id)) &&
    packet.canonicalForms?.tx_hash?.["solana:*"]?.includes("exactly 64 decoded bytes") &&
    !packet.canonicalForms.tx_hash["solana:*"].includes("{64,88}") &&
    solanaRule.includes("decoded byte length exactly 64") &&
    solanaRule.includes("no character-length floor or ceiling") &&
    rule7.includes("A recognized binding or network with no defined canonical form grades unknown (not malformed)") &&
    packet.claimBoundary.includes("Solana tx_hash is the 64-byte transaction signature encoded in base58") &&
    packet.claimBoundary.includes("recognized binding or network with no defined canonical form grades unknown, not malformed");
  record(
    "packet_shape",
    ok,
    ok
      ? "49 settle + 13 observation · Solana 64-byte base58 decoded form · rule 7 recognized-binding/network seam"
      : "unexpected shape",
  );
}

{
  const run03 = run(V03_LEG, V03_PACKET);
  let report = null;
  try {
    report = JSON.parse(run03.stdout);
  } catch {
    report = null;
  }
  const bytes = Buffer.byteLength(run03.stdout, "utf8");
  const digest = sha256(run03.stdout);
  const ok =
    run03.status === 0 &&
    report?.packet === "x402-settlement-reference-v0.3" &&
    report?.passed === 62 &&
    report?.failed === 0 &&
    bytes === PINS.v03ReportBytes &&
    digest === PINS.v03ReportSha256;
  record(
    "v03_runtime",
    ok,
    ok
      ? `62/62 · ${bytes} bytes · report sha256 ${digest}`
      : `exit ${run03.status} passed=${report?.passed} bytes=${bytes} digest=${digest.slice(0, 16)}`,
  );
}

{
  const pin = readBytes(V02_PACKET);
  const run02 = run(V02_LEG, V02_PACKET);
  let report = null;
  try {
    report = JSON.parse(run02.stdout);
  } catch {
    report = null;
  }
  const bytes = Buffer.byteLength(run02.stdout, "utf8");
  const digest = sha256(run02.stdout);
  const pinOk = pin.bytes === PINS.v02PacketBytes && pin.digest === PINS.v02PacketSha256;
  const ok =
    pinOk &&
    run02.status === 0 &&
    report?.packet === "x402-settlement-reference-v0.2" &&
    report?.passed === 52 &&
    report?.failed === 0 &&
    bytes === PINS.v02ReportBytes &&
    digest === PINS.v02ReportSha256;
  record(
    "v02_baseline",
    ok,
    ok
      ? `v0.2 packet frozen · 52/52 unchanged · ${bytes} bytes · report sha256 ${digest}`
      : `pin=${pinOk} exit=${run02.status} passed=${report?.passed} bytes=${bytes} digest=${digest.slice(0, 16)}`,
  );
}

{
  const pin = readBytes(V01_PACKET);
  const run01 = run(V01_LEG, V01_PACKET);
  let report = null;
  try {
    report = JSON.parse(run01.stdout);
  } catch {
    report = null;
  }
  const bytes = Buffer.byteLength(run01.stdout, "utf8");
  const digest = sha256(run01.stdout);
  const pinOk = pin.bytes === PINS.v01PacketBytes && pin.digest === PINS.v01PacketSha256;
  const ok =
    pinOk &&
    run01.status === 0 &&
    report?.packet === "x402-settlement-reference-v0.1" &&
    report?.passed === 44 &&
    report?.failed === 0 &&
    bytes === PINS.v01ReportBytes &&
    digest === PINS.v01ReportSha256;
  record(
    "v01_baseline",
    ok,
    ok
      ? `v0.1 packet frozen · 44/44 unchanged · ${bytes} bytes · report sha256 ${digest}`
      : `pin=${pinOk} exit=${run01.status} passed=${report?.passed} bytes=${bytes} digest=${digest.slice(0, 16)}`,
  );
}

const failed = checks.filter((c) => !c.ok).length;
if (process.argv.includes("--json")) {
  process.stdout.write(JSON.stringify({ passed: checks.length - failed, failed, checks }, null, 2) + "\n");
} else {
  for (const c of checks) process.stdout.write(`${c.ok ? "PASS" : "FAIL"} ${c.id} ${c.detail}\n`);
  process.stdout.write(
    `X402-SETTLEMENT-REFERENCE-V03-SYNC: ${failed === 0 ? "PASS" : "FAIL"} (${checks.length - failed}/${checks.length}) - exit ${failed === 0 ? "0" : "1"}\n`,
  );
}
process.exitCode = failed === 0 ? 0 : 1;
