import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const PACKET = join(REPO, "spec", "x402-resign-evidence-v0.3.json");
const GUARD = join(REPO, "scripts", "x402-resign-evidence-v03-sync.mjs");
const NODE_LEG = join(REPO, "packages", "x402", "resign-evidence-v03.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_resign_evidence_v03.py");
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");

function run(args, opts = {}) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, args, { cwd: REPO, encoding: "utf8", env, ...opts });
}

test("x402 resign-evidence v0.3 sync: packet pin, shape and Node/Python byte parity pass 3/3", () => {
  const packetText = readFileSync(PACKET, "utf8");
  assert.equal(Buffer.byteLength(packetText, "utf8"), 82712);
  assert.equal(sha256(packetText), "f0afa360b75e4b36f100339d0574653d5be0c47e8ff7d567961d9ff159e79345");

  const guard = run([GUARD, "--json"]);
  assert.equal(guard.status, 0, guard.stderr + guard.stdout);
  const summary = JSON.parse(guard.stdout);
  assert.equal(summary.passed, 3);
  assert.equal(summary.failed, 0);
  assert.deepEqual(summary.checks.map((c) => c.id), ["packet_digest", "packet_shape", "runtime_parity"]);
  assert.ok(summary.checks.every((c) => c.ok));

  const nodeRun = run([NODE_LEG, "--packet", PACKET]);
  const pyRun = spawnSync(PYTHON3, [PY_LEG, "--packet", PACKET], { cwd: REPO, encoding: "utf8" });
  assert.equal(nodeRun.status, 0, nodeRun.stderr);
  assert.equal(pyRun.status, 0, pyRun.stderr);
  assert.equal(nodeRun.stdout, pyRun.stdout, "Node and Python legs must print identical bytes");
  const report = JSON.parse(nodeRun.stdout);
  assert.equal(report.passed, 28);
  assert.equal(report.failed, 0);
  assert.equal(Buffer.byteLength(nodeRun.stdout, "utf8"), 39514);
  assert.equal(sha256(nodeRun.stdout), "838096f2df6a278291bb2a5db270619dbdf2ffbb6d093b8d730abeaf720aa915");
  assert.equal(report.branchSummary.nearBranchRatio, "3/14");
});

test("x402 resign-evidence v0.3 sync: a mutated expected verdict is refused by digest and parity", () => {
  const tmp = mkdtempSync(join(tmpdir(), "cg-resign-evidence-v03-"));
  try {
    const packet = JSON.parse(readFileSync(PACKET, "utf8"));
    packet.vectors.find((v) => v.id === "near-entry-one-edit-holds-named").expected.verdict = "not_landed_proven";
    const mutated = join(tmp, "mutated.json");
    writeFileSync(mutated, JSON.stringify(packet, null, 2) + "\n", "utf8");
    const guard = run([GUARD, "--packet", mutated, "--json"]);
    assert.equal(guard.status, 1, guard.stdout + guard.stderr);
    const summary = JSON.parse(guard.stdout);
    assert.equal(summary.failed, 2);
    assert.equal(summary.checks.find((c) => c.id === "packet_digest").ok, false);
    assert.equal(summary.checks.find((c) => c.id === "packet_shape").ok, true);
    assert.equal(summary.checks.find((c) => c.id === "runtime_parity").ok, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
