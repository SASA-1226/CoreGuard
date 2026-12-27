import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  evaluateReplayKeyV02,
  runPacketV02,
  canonicalJson,
  normalizeTermsRoute,
  normalizeTermsRouteWithPayer,
  normalizePayer,
  SPEC,
  PACKET_ID,
  SELLER_SCOPE,
  AUDIT_SCOPE,
  BOUNDARY,
} from "../../packages/x402/replay-key-v02.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.2.json");
const V01_PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "replay-key-v02.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_replay_key_v02.py");
const GUARD = join(REPO, "scripts", "x402-replay-key-v02-sync.mjs");
const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const V01_BYTES = readFileSync(V01_PACKET_PATH);
const REPORT_SHA256 = "544e86ce861bbb35656e4e4e99dc9773e6cf4fa5bd8bd12d70245e7e33b85195";
const REPORT_BYTES = 128152;
const EXACT_PREIMAGE = '["exact","eip155:84532","0x036cbd53842c5426634e7929541ec2318f3dcf7e","10000","0xabcdef0123456789abcdef0123456789abcdef01","GET","/paid/resource-a"]';
const EXACT_SHA256 = "38ae0c19733bb23386be04935851eb0ebedd06da5665eca1306a5a278733c507";
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const childEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};
const byId = (id) => PACKET.vectors.find((v) => v.id === id);

test("replay-key v0.2 packet: 36/36 vectors pass with the frozen canonical report and v0.1 stays untouched", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.vectors.length, 36);
  assert.equal(PACKET.source.v01FrozenUntouched, true);
  assert.equal(PACKET.scope.realHeldSequence, false);
  assert.equal(PACKET.scope.hashChainVerified, false);
  assert.equal(PACKET.scope.noParticipantCodeRun, true);
  assert.equal(V01_BYTES.length, 105181);
  assert.equal(createHash("sha256").update(V01_BYTES).digest("hex"), "80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651");
  const report = runPacketV02(PACKET);
  assert.equal(report.passed, 36);
  assert.equal(report.failed, 0);
  assert.ok(report.cases.every((c) => c.ok === true));
  const line = canonicalJson(report) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(sha256(line), REPORT_SHA256);
  const s = report.branchSummary;
  assert.equal(s.rows, 36);
  assert.equal(s.sellerRows, 23);
  assert.equal(s.bcnRows, 13);
  assert.equal(s.sellerReplayHits, 8);
  assert.equal(s.sellerConflicts409, 9);
  assert.equal(s.sellerInputInvalid, 3);
  assert.equal(s.legitimateRetryRefused, 1);
  assert.equal(s.secondWalletServedFirstBody, 1);
  assert.equal(s.storedBodyServedForDifferentBody, 1);
  assert.equal(s.differentTermsReplayed, 1);
  assert.equal(s.sellerDefectRows, 3);
  assert.equal(s.bcnPreAuthorizationRefusals, 1);
  assert.equal(s.bcnIgnoredEvents, 2);
  assert.equal(s.bcnAuditMalformed, 4);
  assert.equal(s.bcnRealHeldSequences, 0);
  assert.equal(s.bcnHashChainVerified, 0);
  assert.equal(s.bcnPollCountRecoverable, 0);
  assert.equal(s.automaticChecksObserved, 0);
  assert.equal(s.textIgnoredRows, 36);
});

test("replay-key v0.2 sync guard: packet pin, shape and Node/Python byte parity pass 3/3", () => {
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

test("replay-key v0.2 guard negative control: a mutated expected verdict fails both legs and the guard", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-replay-key-v02-sync-"));
  try {
    const mutated = clone(PACKET);
    mutated.vectors.find((v) => v.id === "signed-bytes-only-refuses-legitimate-resign").expected.httpStatus = 200;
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
    assert.equal(JSON.parse(nodeRun.stdout).passed, 35);
    assert.equal(JSON.parse(nodeRun.stdout).failed, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("exact #4930 e858720 preimage: printed string, sha256 and payer variant agree", () => {
  const exact = byId("terms-route-exact-e858720-fingerprint-string");
  assert.equal(exact.expected.termsRoutePreimage, EXACT_PREIMAGE);
  assert.equal(exact.expected.termsRouteFingerprint, EXACT_SHA256);
  assert.equal(sha256(EXACT_PREIMAGE), EXACT_SHA256);
  assert.equal(normalizeTermsRoute(exact.input.request.terms, "get", "/paid/resource-a"), EXACT_PREIMAGE);
  assert.equal(
    normalizeTermsRouteWithPayer(exact.input.request.terms, "GET", "/paid/resource-a", "0x1111111111111111111111111111111111111111"),
    EXACT_PREIMAGE.slice(0, -1) + ',"0x1111111111111111111111111111111111111111"]',
  );
  assert.equal(exact.expected.signedBytesFingerprint, sha256("sig-bytes-wallet-a-0001") + ":" + sha256(""));
  assert.equal(normalizePayer("0xAbCdEf0123456789aBCdef0123456789AbCdEf02"), "0xabcdef0123456789abcdef0123456789abcdef02");
  assert.equal(normalizePayer("PayerBase58AbCd"), "PayerBase58AbCd");
});

test("two questions stay separate: re-sign, second wallet and changed terms each land on their own row", () => {
  const resignSigned = byId("signed-bytes-only-refuses-legitimate-resign").expected;
  assert.equal(resignSigned.httpStatus, 409);
  assert.equal(resignSigned.legitimateRetryRefused, true);
  assert.equal(resignSigned.reSignSamePayer, true);
  assert.equal(resignSigned.storedResponseServed, null);

  for (const id of [
    "terms-route-allows-legitimate-resign",
    "terms-route-payer-allows-legitimate-resign",
    "terms-route-payer-body-allows-legitimate-resign",
  ]) {
    const r = byId(id).expected;
    assert.equal(r.replay, true, id);
    assert.equal(r.legitimateRetryRefused, false, id);
    assert.equal(r.storedResponseServed.status, 200, id);
  }

  const secondWalletTerms = byId("terms-route-serves-second-wallet-same-terms").expected;
  assert.equal(secondWalletTerms.replay, true);
  assert.equal(secondWalletTerms.secondWalletSameTerms, true);
  assert.equal(secondWalletTerms.secondWalletServedFirstBody, true);

  const secondWalletPayer = byId("terms-route-payer-conflicts-second-wallet-same-terms").expected;
  assert.equal(secondWalletPayer.httpStatus, 409);
  assert.equal(secondWalletPayer.secondWalletSameTerms, true);
  assert.equal(secondWalletPayer.storedResponseServed, null);

  const termsChanged = byId("signed-bytes-replays-different-terms-same-signature-bytes").expected;
  assert.equal(termsChanged.replay, true);
  assert.equal(termsChanged.differentTermsReplayed, true);
  assert.equal(termsChanged.sameTermsRoute, false);

  const changedTermsPayer = byId("terms-route-payer-terms-change-is-409-identity-mismatch").expected;
  assert.equal(changedTermsPayer.httpStatus, 409);
  assert.equal(changedTermsPayer.sameTermsRoute, false);

  const headerOnly = byId("terms-route-payer-header-only-is-not-verified").expected;
  assert.equal(headerOnly.verdict, "input_invalid");
  assert.deepEqual(headerOnly.issues, ["PAYER_NOT_VERIFIED", "PAYER_HEADER_IGNORED"]);
  assert.equal(headerOnly.payerSource, "asserted_header_rejected");
});

test("body, amount type and payer encoding blind spots are named rows, not hidden", () => {
  const bodyNoDigest = byId("terms-route-payer-replays-different-body-same-terms-payer").expected;
  assert.equal(bodyNoDigest.replay, true);
  assert.equal(bodyNoDigest.storedBodyServedForDifferentBody, true);
  assert.equal(bodyNoDigest.differentBodySameTermsPayer, true);

  assert.equal(byId("terms-route-payer-body-conflicts-different-body").expected.httpStatus, 409);
  assert.equal(byId("signed-bytes-conflicts-different-body").expected.httpStatus, 409);
  assert.equal(byId("terms-route-payer-checksum-and-lowercase-payer-same").expected.replay, true);
  assert.equal(byId("terms-route-payer-base58-payer-case-sensitive").expected.httpStatus, 409);
  assert.equal(byId("terms-route-amount-string-vs-number-differ").expected.httpStatus, 409);
  assert.equal(byId("terms-route-payer-route-change-is-409-request-binding").expected.identityChecked, false);
  assert.equal(byId("terms-route-amount-boolean-invalid").expected.verdict, "input_invalid");
  assert.deepEqual(byId("terms-route-amount-boolean-invalid").expected.issues, ["REQUEST_TERM_AMOUNT_INVALID"]);
  assert.equal(byId("ttl-expired-terms-route-stores-new-row").expected.replayExpired, true);
  assert.equal(byId("ttl-expired-terms-route-stores-new-row").expected.debitedUnits, 1);
  assert.equal(byId("first-use-verified-terms-route-payer-stores-row").expected.debitedUnits, 1);
  assert.equal(byId("unverified-terms-route-payer-cannot-occupy-id").expected.httpStatus, 402);
});

test("bcn-pay audit rows follow documented event names only, keep the hash chain unverified and never claim a real held sequence", () => {
  const refused = byId("bcn-audit-refused-rule-refusal-frees-key").expected;
  assert.equal(refused.keyState, "free");
  assert.equal(refused.refusalClass, "pre_authorization");
  assert.equal(refused.retryOutcome, "fresh_attempt_allowed");
  assert.equal(refused.realHeldSequence, false);

  const pending = byId("bcn-audit-pending-holds-unresolved-key").expected;
  assert.equal(pending.keyState, "pending_owner");
  assert.equal(pending.keyReusable, false);
  assert.equal(pending.retryOutcome, "blocked_unresolved_payment");

  const unknownTrue = byId("bcn-audit-failed-unknown-true-stays-sending").expected;
  assert.equal(unknownTrue.keyState, "sending");
  assert.equal(unknownTrue.amountCountedInRollingLimit, true);
  assert.equal(unknownTrue.reconcileRequired, true);
  assert.equal(unknownTrue.transactionHash, null);

  const unknownFalse = byId("bcn-audit-failed-unknown-false-wallet-code-failed-bound").expected;
  assert.equal(unknownFalse.keyState, "failed_bound");
  assert.equal(unknownFalse.amountCountedInRollingLimit, false);
  assert.equal(unknownFalse.retryOutcome, "fresh_key_can_start_new_payment");

  const sentReconciled = byId("bcn-audit-sent-then-reconciled-sent-settles").expected;
  assert.equal(sentReconciled.keyState, "settled");
  assert.equal(sentReconciled.amountCountedInRollingLimit, true);
  assert.equal(sentReconciled.transactionHash, "tx_sent_0001");

  const failedReconciled = byId("bcn-audit-sending-reconciled-failed-releases-still-bound").expected;
  assert.equal(failedReconciled.keyState, "released_failed");
  assert.equal(failedReconciled.amountCountedInRollingLimit, false);
  assert.equal(failedReconciled.keyReusable, false);
  assert.equal(failedReconciled.freshKeyMayStartNewPayment, true);

  const noop = byId("bcn-audit-noop-checks-write-no-event").expected;
  assert.equal(noop.eventCount, 1);
  assert.equal(noop.noopChecksProvided, 5);
  assert.equal(noop.noopChecksVisibleInLog, 0);
  assert.equal(noop.pollCountRecoverableFromLog, false);

  const ignored = byId("bcn-audit-other-events-ignored").expected;
  assert.equal(ignored.ignoredEvents, 2);
  assert.equal(ignored.eventCount, 1);
  assert.equal(ignored.keyState, "pending_owner");

  const missing = byId("bcn-audit-missing-reason-is-malformed").expected;
  assert.equal(missing.verdict, "audit_event_malformed");
  assert.deepEqual(missing.issues, ["AUDIT_0_REFUSED_REASON_INVALID"]);
  assert.deepEqual(byId("bcn-audit-invalid-time-is-malformed").expected.issues, ["AUDIT_0_TIME_INVALID"]);
  assert.deepEqual(byId("bcn-audit-refused-after-pending-is-malformed").expected.issues, ["AUDIT_1_REFUSED_AFTER_KEY_HELD"]);
  assert.deepEqual(byId("bcn-audit-reconciled-without-sending-is-malformed").expected.issues, ["AUDIT_0_RECONCILED_WITHOUT_SENDING_RECORD"]);

  const chain = byId("bcn-audit-hash-chain-fields-not-verified").expected;
  assert.equal(chain.auditHashChainFieldsPresent, true);
  assert.equal(chain.auditHashChainVerified, false);
  assert.equal(chain.realHeldSequence, false);

  assert.equal(PACKET.auditScope.hashChainVerified, false);
  assert.equal(PACKET.auditScope.realHeldSequenceAvailable, false);
  assert.equal(PACKET.auditScope.noopCheckWritesNoEvent, true);
  assert.equal(PACKET.auditScope.refusedRowStoredWithoutCallerKey, true);
  assert.equal(PACKET.auditScope.postAuthorizationRefusalInBcnPay, false);
  assert.equal(PACKET.auditScope.payerInBcnRecords, false);
});

test("every outcome prints frozen scopes, boundary and ignores free text; input objects are not mutated", () => {
  for (const vector of PACKET.vectors) {
    const snapshot = clone(vector.input);
    const result = evaluateReplayKeyV02(vector.input);
    assert.equal(result.spec, SPEC);
    assert.deepEqual(result.sellerScope, { ...SELLER_SCOPE });
    assert.deepEqual(result.auditScope, { ...AUDIT_SCOPE });
    assert.deepEqual(result.keyScope, { namespace: "one_owner_one_agent_local_db", requestKeySentToSeller: false });
    assert.equal(result.boundary, BOUNDARY);
    assert.equal(result.textIgnored, true);
    assert.deepEqual(vector.input, snapshot);
    if (result.side === "seller" && result.replay === true) {
      assert.notEqual(result.storedResponseServed, null);
      assert.equal(result.debitedUnits, 0);
      assert.equal(result.verificationRequired, false);
      assert.equal(result.rowWritten, false);
    }
    if (result.side === "seller" && result.httpStatus === 409) {
      assert.equal(result.conflict, true);
      assert.equal(result.storedResponseServed, null);
      assert.equal(result.replay, false);
    }
  }
  const badSide = evaluateReplayKeyV02({ side: "both" });
  assert.equal(badSide.verdict, "input_invalid");
  assert.deepEqual(badSide.issues, ["SIDE_INVALID"]);
});
