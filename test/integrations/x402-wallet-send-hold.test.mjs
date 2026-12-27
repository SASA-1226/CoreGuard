import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  evaluateWalletSend,
  runPacket,
  canonicalJson,
  CHECK_TRIGGERS,
  TRUST_SCOPE,
  BOUNDARY,
  SPEC,
  PACKET_ID,
} from "../../packages/x402/wallet-send-hold.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-wallet-send-hold-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "wallet-send-hold.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_wallet_send_hold.py");
const GUARD = join(REPO, "scripts", "x402-wallet-send-hold-sync.mjs");
const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT_SHA256 = "46ef38605aff5c33d4d3cdf1af83257f3728a9c31d26acd21aa88e59df901a52";
const REPORT_BYTES = 38020;
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const childEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};

test("wallet-send packet: 28/28 vectors pass with the frozen canonical report", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.vectors.length, 28);
  const report = runPacket(PACKET);
  assert.equal(report.passed, 28);
  assert.equal(report.failed, 0);
  assert.ok(report.cases.every((c) => c.ok === true));
  const line = canonicalJson(report) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(sha256(line), REPORT_SHA256);
  assert.equal(report.branchSummary.rows, 28);
  assert.equal(report.branchSummary.released, 7);
  assert.equal(report.branchSummary.held, 17);
  assert.equal(report.branchSummary.invalid, 4);
  assert.equal(report.branchSummary.automaticChecksObserved, 0);
  assert.equal(report.branchSummary.releaseAuthority, "buyer_wallet");
  assert.equal(report.branchSummary.textIgnoredRows, 28);
  assert.equal(report.branchSummary.negativeAnswerChecks, 8);
  assert.equal(report.branchSummary.checksWithPrintedTrigger, 7);
});

test("wallet-send sync guard: packet pin, shape and Node/Python byte parity pass 3/3", () => {
  const run = spawnSync(process.execPath, [GUARD, "--json"], { cwd: REPO, encoding: "utf8", env: childEnv() });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const summary = JSON.parse(run.stdout);
  assert.equal(summary.passed, 3);
  assert.equal(summary.failed, 0);
  assert.deepEqual(summary.checks.map((c) => [c.id, c.ok]), [
    ["packet_digest", true],
    ["packet_shape", true],
    ["runtime_parity", true],
  ]);
});

test("wallet-send guard negative control: a mutated expected verdict fails both legs and the guard", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-wallet-send-sync-"));
  try {
    const mutated = clone(PACKET);
    mutated.vectors[9].expected.newPaymentAllowed = false;
    const mutatedPath = join(dir, "mutated.json");
    writeFileSync(mutatedPath, JSON.stringify(mutated, null, 2) + "\n", "utf8");
    const guardRun = spawnSync(process.execPath, [GUARD, "--packet", mutatedPath, "--json"], { cwd: REPO, encoding: "utf8", env: childEnv() });
    assert.equal(guardRun.status, 1);
    const guardSummary = JSON.parse(guardRun.stdout);
    assert.equal(guardSummary.failed, 2);
    assert.deepEqual(guardSummary.checks.map((c) => [c.id, c.ok]), [
      ["packet_digest", false],
      ["packet_shape", true],
      ["runtime_parity", false],
    ]);
    const nodeRun = spawnSync(process.execPath, [NODE_LEG, "--packet", mutatedPath], { cwd: REPO, encoding: "utf8", env: childEnv() });
    const pyRun = spawnSync(PYTHON3, [PY_LEG, "--packet", mutatedPath], { cwd: REPO, encoding: "utf8", env: childEnv() });
    assert.equal(nodeRun.status, 1);
    assert.equal(pyRun.status, 1);
    assert.equal(nodeRun.stdout, pyRun.stdout);
    assert.equal(JSON.parse(nodeRun.stdout).passed, 27);
    assert.equal(JSON.parse(nodeRun.stdout).failed, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("every outcome prints the same trust scope, check triggers, automatic:false and ignored text", () => {
  for (const vector of PACKET.vectors) {
    const result = evaluateWalletSend(vector.input);
    assert.equal(result.spec, SPEC);
    assert.deepEqual(result.trustScope, { ...TRUST_SCOPE });
    assert.equal(result.trustScope.releaseAuthority, "buyer_wallet");
    assert.equal(result.trustScope.chainCheck, false);
    assert.equal(result.trustScope.secondNodeCheck, false);
    assert.equal(result.trustScope.restoredWalletCouldFalselyDenySentTransaction, true);
    assert.deepEqual(result.check.triggers, [...CHECK_TRIGGERS]);
    assert.equal(result.check.automatic, false);
    assert.equal(result.textIgnored, true);
    assert.equal(result.boundary, BOUNDARY);
    if (result.reservationStatus === "released") {
      assert.equal(result.newPaymentAllowed, true);
      assert.equal(result.amountCountedInRollingLimit, false);
    } else if (result.reservationStatus === "held") {
      assert.equal(result.newPaymentAllowed, false);
      assert.equal(result.amountCountedInRollingLimit, true);
    } else {
      assert.equal(result.newPaymentAllowed, false);
      assert.equal(result.amountCountedInRollingLimit, false);
    }
  }
});

test("error code presence decides failure, not error text; boundary 1799 vs 1800 seconds is inclusive", () => {
  const base = PACKET.vectors[0].input;
  const make = (events, extra = {}) => {
    const input = clone(base);
    input.walletEvents = events;
    return { ...input, ...extra };
  };
  const at = (seconds) => new Date(Date.UTC(2026, 11, 26, 21, 0, 0) + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const hash = base.attempt.transactionHash;
  const errorWithCode = evaluateWalletSend(make([{ at: at(0), kind: "error_code", errorCode: "E_REJECT", text: "wallet said failed" }]));
  const errorWithCodeOtherText = evaluateWalletSend(make([{ at: at(0), kind: "error_code", errorCode: "E_REJECT", text: "success" }]));
  assert.equal(errorWithCode.verdict, "released_on_error_code");
  assert.deepEqual(errorWithCode, errorWithCodeOtherText);
  const textOnly = evaluateWalletSend(make([{ at: at(0), kind: "error_text_only", text: "ERROR: failed; E_REJECT" }]));
  assert.equal(textOnly.verdict, "held_sending");
  assert.equal(textOnly.holdCause, "error_text_without_code_not_failure");
  assert.equal(textOnly.newPaymentAllowed, false);

  const justShort = evaluateWalletSend(make([{ at: at(1799), kind: "not_found", trigger: "status_ask", transactionHash: hash }]));
  assert.equal(justShort.verdict, "release_pending_next_check");
  assert.equal(justShort.waitElapsedSeconds, 1799);
  assert.equal(justShort.newPaymentAllowed, false);
  const atBoundary = evaluateWalletSend(make([{ at: at(1800), kind: "not_found", trigger: "status_ask", transactionHash: hash }]));
  assert.equal(atBoundary.verdict, "released_after_negative_answer_and_wait");
  assert.equal(atBoundary.waitElapsedSeconds, 1800);
  assert.equal(atBoundary.newPaymentAllowed, true);
});

test("pre-record, trigger and proposal negative controls fail closed and inputs are not mutated", () => {
  const base = clone(PACKET.vectors[0].input);
  const at = (seconds) => new Date(Date.UTC(2026, 11, 26, 21, 0, 0) + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const hash = base.attempt.transactionHash;
  const noPreRecord = clone(base);
  delete noPreRecord.attempt.preRecordedAt;
  noPreRecord.walletEvents = [{ at: at(0), kind: "error_code", errorCode: "E_REJECT" }];
  const noPre = evaluateWalletSend(noPreRecord);
  assert.equal(noPre.verdict, "pre_record_violation");
  assert.equal(noPre.holdCause, "pre_record_missing");
  assert.equal(noPre.newPaymentAllowed, false);

  const preAfter = clone(base);
  preAfter.attempt.preRecordedAt = at(1);
  assert.equal(evaluateWalletSend(preAfter).holdCause, "pre_record_after_wallet_ask");

  const badProposal = clone(base);
  badProposal.proposedPayment = { kind: "pay_again_somehow" };
  const bad = evaluateWalletSend(badProposal);
  assert.equal(bad.verdict, "input_invalid");
  assert.equal(bad.holdCause, "proposed_payment_malformed");

  const automatic = clone(PACKET.vectors[11].input);
  const before = clone(automatic);
  const auto = evaluateWalletSend(automatic);
  assert.deepEqual(automatic, before);
  assert.equal(auto.verdict, "held_sending");
  assert.equal(auto.check.decidingTrigger, "automatic");
  assert.equal(auto.decidingEvent.trigger, "automatic");
  assert.equal(auto.decidingEvent.transactionHash, hash);

  const wrongHash = "ef".repeat(32);
  const wrong = evaluateWalletSend({
    ...clone(base),
    walletEvents: [{ at: at(2000), kind: "not_found", trigger: "refetch", transactionHash: wrongHash }],
  });
  assert.equal(wrong.holdCause, "release_wrong_transaction");
  assert.equal(wrong.decidingEvent.transactionHash, wrongHash);
  assert.equal(wrong.check.decidingCheckAt, at(2000));

  const badTriggerType = evaluateWalletSend({
    ...clone(base),
    walletEvents: [{ at: at(2000), kind: "not_found", trigger: 7, transactionHash: hash }],
  });
  assert.equal(badTriggerType.holdCause, "check_trigger_unrecognized");
  assert.equal(badTriggerType.decidingEvent.trigger, null);

  const negative = evaluateWalletSend({
    ...clone(base),
    policy: { minReleaseWaitSeconds: -1 },
  });
  assert.equal(negative.verdict, "policy_malformed");
  assert.equal(negative.earliestReleaseCheckAt, null);
});
