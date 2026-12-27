import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  evaluateReplayKey,
  runPacket,
  canonicalJson,
  KEY_SCOPE,
  SELLER_SCOPE,
  BOUNDARY,
  SPEC,
  PACKET_ID,
} from "../../packages/x402/replay-key.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "replay-key.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_replay_key.py");
const GUARD = join(REPO, "scripts", "x402-replay-key-sync.mjs");
const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT_SHA256 = "ced8118cc78eb59f623f9f93686d08e28afeebfa19407f9a30ebecf7653004fb";
const REPORT_BYTES = 57896;
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const childEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};

test("replay-key packet: 34/34 vectors pass with the frozen canonical report", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.vectors.length, 34);
  const report = runPacket(PACKET);
  assert.equal(report.passed, 34);
  assert.equal(report.failed, 0);
  assert.ok(report.cases.every((c) => c.ok === true));
  const line = canonicalJson(report) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(sha256(line), REPORT_SHA256);
  const s = report.branchSummary;
  assert.equal(s.rows, 34);
  assert.equal(s.callerRows, 21);
  assert.equal(s.sellerRows, 13);
  assert.equal(s.callerPreAuthorizationRefusals, 3);
  assert.equal(s.callerPostAuthorizationRefusals, 4);
  assert.equal(s.callerReplayStates, 10);
  assert.equal(s.callerFreshAttemptsAllowed, 5);
  assert.equal(s.callerBlockedUnresolved, 3);
  assert.equal(s.sellerConflicts409, 4);
  assert.equal(s.sellerReplayHits, 4);
  assert.equal(s.sellerDefectRows, 1);
  assert.equal(s.sellerRowsWritten, 1);
  assert.equal(s.sellerRateLimited, 1);
  assert.equal(s.sellerStoredBodiesServed, 4);
  assert.equal(s.automaticChecksObserved, 0);
  assert.equal(s.requestKeySentToSeller, false);
  assert.equal(s.replayPathRecoversSigner, false);
  assert.equal(s.textIgnoredRows, 34);
});

test("replay-key sync guard: packet pin, shape and Node/Python byte parity pass 3/3", () => {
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

test("replay-key guard negative control: a mutated expected verdict fails both legs and the guard", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-replay-key-sync-"));
  try {
    const mutated = clone(PACKET);
    mutated.vectors[5].expected.refusalClass = "pre_authorization";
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
    assert.equal(JSON.parse(nodeRun.stdout).passed, 33);
    assert.equal(JSON.parse(nodeRun.stdout).failed, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("every outcome prints the frozen scopes, ignores text and keeps replay bound to the proof", () => {
  for (const vector of PACKET.vectors) {
    const result = evaluateReplayKey(vector.input);
    assert.equal(result.spec, SPEC);
    assert.deepEqual(result.keyScope, { ...KEY_SCOPE });
    assert.deepEqual(result.sellerScope, { ...SELLER_SCOPE });
    assert.equal(result.keyScope.requestKeySentToSeller, false);
    assert.equal(result.sellerScope.replayPathRecoversSigner, false);
    assert.equal(result.textIgnored, true);
    assert.equal(result.boundary, BOUNDARY);
    if (result.side === "caller" && result.keyState !== "none") {
      assert.equal(result.keyReusable, result.keyState === "free");
      assert.equal(result.paymentsCreated === 1, result.keyState !== "free");
      if (["bound", "sending", "accepted", "post_authorization_refusal_pending"].includes(result.keyState)) {
        assert.equal(result.amountCountedInRollingLimit, true);
        assert.equal(result.freshKeyMayStartNewPayment, false);
        assert.equal(result.newPaymentRule, "blocked_while_unresolved");
      }
      if (["failed_bound", "released_failed", "settled"].includes(result.keyState)) {
        assert.equal(result.freshKeyMayStartNewPayment, true);
        assert.equal(result.newPaymentRule, "fresh_key_required");
      }
    }
    if (result.side === "seller" && result.replay === true) {
      assert.notEqual(result.storedResponseServed, null);
      assert.equal(result.signerRecoveredOnReplay, false);
      assert.equal(result.payerOnReplay, "bound_to_proof");
    }
    if (result.side === "seller" && result.httpStatus === 409) {
      assert.equal(result.conflict, true);
      assert.equal(result.storedResponseServed, null);
      assert.equal(result.replay, false);
    }
  }
});

test("caller refusal split: authorizationExists decides the class, not the answer name", () => {
  const base = { side: "caller", requestKey: "rk_local_4198_0001" };
  const pre = evaluateReplayKey({ ...base, events: [{ kind: "refusal", reason: "over_limit", authorizationExists: false }], retry: { requestKey: "same" } });
  assert.equal(pre.refusalClass, "pre_authorization");
  assert.equal(pre.keyReusable, true);
  assert.equal(pre.retryOutcome, "fresh_attempt_allowed");
  assert.equal(pre.newPaymentAllowed, true);

  const post = evaluateReplayKey({
    ...base,
    events: [{ kind: "bind" }, { kind: "refusal", reason: "over_limit", authorizationExists: true }],
    retry: { requestKey: "same" },
  });
  assert.equal(post.refusalClass, "post_authorization");
  assert.equal(post.keyState, "post_authorization_refusal_pending");
  assert.equal(post.keyReusable, false);
  assert.equal(post.amountCountedInRollingLimit, true);
  assert.equal(post.reconcileRequired, true);
  assert.equal(post.retryOutcome, "replay_existing_state");
  assert.equal(post.newPaymentAllowed, false);

  const postFresh = evaluateReplayKey({
    ...base,
    events: [{ kind: "bind" }, { kind: "refusal", reason: "denied", authorizationExists: true }],
    retry: { requestKey: "fresh" },
  });
  assert.equal(postFresh.retryOutcome, "blocked_unresolved_payment");
  assert.equal(postFresh.newPaymentAllowed, false);

  const missingFlag = evaluateReplayKey({ ...base, events: [{ kind: "refusal", reason: "over_limit" }] });
  assert.equal(missingFlag.verdict, "event_malformed");
  assert.equal(missingFlag.keyReusable, false);
  assert.deepEqual(missingFlag.issues, ["EVENT_0_AUTHORIZATION_EXISTS_MISSING"]);

  const badOrder = evaluateReplayKey({ ...base, events: [{ kind: "bind" }, { kind: "bind" }] });
  assert.equal(badOrder.verdict, "event_malformed");
  assert.deepEqual(badOrder.issues, ["EVENT_1_BIND_ON_NON_FREE_KEY"]);

  const hash = "a1".repeat(32);
  const textOnly = evaluateReplayKey({ ...base, events: [{ kind: "bind" }, { kind: "wallet_error", text: "Error: failed" }], retry: { requestKey: "same" } });
  assert.equal(textOnly.keyState, "sending");
  assert.equal(textOnly.reason, "wallet_error_without_code_is_unknown");
  assert.equal(textOnly.amountCountedInRollingLimit, true);
  assert.equal(textOnly.reconcileRequired, true);

  const coded = evaluateReplayKey({ ...base, events: [{ kind: "bind" }, { kind: "wallet_error", errorCode: "E_REJECT", text: "success" }], retry: { requestKey: "fresh" } });
  assert.equal(coded.keyState, "failed_bound");
  assert.equal(coded.amountCountedInRollingLimit, false);
  assert.equal(coded.retryOutcome, "fresh_key_can_start_new_payment");
  assert.equal(coded.newPaymentAllowed, true);

  const released = evaluateReplayKey({
    ...base,
    events: [{ kind: "bind" }, { kind: "no_answer", transactionHash: hash }, { kind: "reconcile", outcome: "not_found_after_wait" }],
    retry: { requestKey: "same" },
  });
  assert.equal(released.keyState, "released_failed");
  assert.equal(released.keyReusable, false);
  assert.equal(released.amountCountedInRollingLimit, false);
  assert.equal(released.retryOutcome, "replay_existing_state");
  assert.equal(released.freshKeyMayStartNewPayment, true);
  assert.equal(released.transactionHash, hash);

  const badRetry = evaluateReplayKey({ ...base, events: [], retry: { requestKey: "other" } });
  assert.equal(badRetry.verdict, "input_invalid");
  assert.deepEqual(badRetry.issues, ["RETRY_KEY_INVALID"]);
});

test("seller binding: fingerprint, 409 conflicts, paymentId-only defect, TTL boundary and fail-closed input", () => {
  const request = { id: "pid_4198_0001", method: "GET", path: "/paid/resource-a", body: "", signatureBytes: "sig-bytes-wallet-a-0001" };
  const stored = { status: 200, body: "{\"ok\":true}" };
  const policy = { replayTtlSeconds: 600, unknownTxChecks: { used: 0, limit: 20 } };
  const prior = { ...request, storedResponse: stored, debitedUnits: 1, ageSeconds: 60 };
  const call = (overrides = {}) => evaluateReplayKey({
    side: "seller",
    cacheMode: "request_bound",
    request,
    verification: "verified",
    prior,
    policy,
    ...overrides,
  });

  const hit = call();
  assert.equal(hit.verdict, "replay_hit_request_and_fingerprint_matched");
  assert.deepEqual(hit.storedResponseServed, stored);
  assert.equal(hit.debitedUnits, 0);
  assert.equal(hit.signerRecoveredOnReplay, false);

  const otherWallet = call({ request: { ...request, signatureBytes: "sig-bytes-wallet-b-0002" } });
  assert.equal(otherWallet.httpStatus, 409);
  assert.equal(otherWallet.verdict, "conflict_409_fingerprint_mismatch");
  assert.equal(otherWallet.storedResponseServed, null);
  assert.equal(otherWallet.fingerprintChecked, true);

  const otherPath = call({ request: { ...request, path: "/paid/resource-b" } });
  assert.equal(otherPath.httpStatus, 409);
  assert.equal(otherPath.fingerprintChecked, false);
  assert.equal(otherPath.verdict, "conflict_409_request_binding_mismatch");

  const otherBody = call({ request: { ...request, body: "{\"q\":2}" } });
  assert.equal(otherBody.httpStatus, 409);
  assert.equal(otherBody.verdict, "conflict_409_fingerprint_mismatch");

  const defect = call({ cacheMode: "payment_id_only", request: { ...request, path: "/paid/resource-b", body: "{\"q\":2}", signatureBytes: "sig-bytes-wallet-b-0002" } });
  assert.equal(defect.verdict, "id_only_cache_serves_cached_body_for_different_request");
  assert.deepEqual(defect.storedResponseServed, stored);
  assert.equal(defect.responseMatchesRequest, false);
  assert.equal(defect.conflict, false);
  assert.equal(defect.requestBindingChecked, false);

  const beforeExpiry = call({ prior: { ...prior, ageSeconds: 599 } });
  assert.equal(beforeExpiry.replay, true);
  assert.equal(beforeExpiry.replayExpired, false);
  assert.equal(beforeExpiry.remainingTtlSeconds, 1);
  const atExpiry = call({ prior: { ...prior, ageSeconds: 600 }, verification: "unknown_transaction" });
  assert.equal(atExpiry.replay, false);
  assert.equal(atExpiry.replayExpired, true);
  assert.equal(atExpiry.remainingTtlSeconds, 0);
  assert.equal(atExpiry.storedResponseServed, null);
  assert.equal(atExpiry.httpStatus, 402);

  const otherIdPrior = call({ prior: { ...prior, id: "pid_other" } });
  assert.equal(otherIdPrior.verdict, "first_use_verified_store_row_after_debit");
  assert.equal(otherIdPrior.rowWritten, true);

  const rateLimited = call({ prior: null, verification: "unknown_transaction", policy: { replayTtlSeconds: 600, unknownTxChecks: { used: 20, limit: 20 } } });
  assert.equal(rateLimited.httpStatus, 429);
  assert.equal(rateLimited.unknownTxCheckPerformed, false);
  assert.equal(rateLimited.rowWritten, false);

  const unpaidPrior = call({ prior: { ...prior, debitedUnits: 0 } });
  assert.equal(unpaidPrior.verdict, "input_invalid");
  assert.deepEqual(unpaidPrior.issues, ["PRIOR_DEBITED_UNITS_INVALID"]);

  const badMode = call({ cacheMode: "id_only" });
  assert.equal(badMode.verdict, "input_invalid");
  assert.deepEqual(badMode.issues, ["CACHE_MODE_INVALID"]);

  const input = { side: "seller", cacheMode: "request_bound", request: { ...request }, verification: "verified", prior: { ...prior, storedResponse: { ...stored } }, policy: { ...policy, unknownTxChecks: { ...policy.unknownTxChecks } } };
  const snapshot = clone(input);
  evaluateReplayKey(input);
  assert.deepEqual(input, snapshot);

  const badSide = evaluateReplayKey({ side: "both" });
  assert.equal(badSide.verdict, "input_invalid");
  assert.deepEqual(badSide.issues, ["SIDE_INVALID"]);
});
