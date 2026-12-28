import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUDIT_SCOPE,
  BOUNDARY,
  PACKET_ID,
  SELLER_SCOPE,
  SPEC,
  ZERO64,
  auditHash,
  evaluateReplayKeyV03,
  runPacketV03,
} from "../../packages/x402/replay-key-v03.mjs";
import { canonicalJson } from "../../packages/x402/replay-key-v02.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.3.json");
const V02_PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.2.json");
const V01_PACKET_PATH = join(REPO, "spec", "x402-replay-key-v0.1.json");
const NODE_LEG = join(REPO, "packages", "x402", "replay-key-v03.mjs");
const PY_LEG = join(REPO, "implementations", "python", "x402_replay_key_v03.py");
const GUARD = join(REPO, "scripts", "x402-replay-key-v03-sync.mjs");
const PYTHON3 = process.platform === "win32" ? "python" : "python3";
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const V02_BYTES = readFileSync(V02_PACKET_PATH);
const V01_BYTES = readFileSync(V01_PACKET_PATH);
const REPORT_SHA256 = "8da06d9debb7358990b36602d8d0576fff9c69874b9034657cedf72cbbe7234b";
const REPORT_BYTES = 347442;
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const childEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};
const byId = (id) => PACKET.vectors.find((v) => v.id === id);
const exp = (id) => byId(id).expected;

test("replay-key v0.3 packet: 63/63 vectors, frozen report, v0.1 and v0.2 untouched", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.vectors.length, 63);
  assert.equal(PACKET.source.v01FrozenUntouched, true);
  assert.equal(PACKET.source.v02FrozenUntouched, true);
  assert.equal(PACKET.source.bytecoinCorrectionComment, "8160821419");
  assert.equal(PACKET.scope.realHeldSequence, false);
  assert.equal(PACKET.scope.hashChainVerified, false);
  assert.equal(PACKET.scope.hashChainFormulaVerifiedOnSyntheticLines, true);
  assert.equal(PACKET.scope.noParticipantCodeRun, true);
  assert.equal(V01_BYTES.length, 105181);
  assert.equal(
    createHash("sha256").update(V01_BYTES).digest("hex"),
    "80e5cac7c08d8d14bc69a5335be8418bf420acbd8b137ed75e6d0254db122651",
  );
  assert.equal(V02_BYTES.length, 219412);
  assert.equal(
    createHash("sha256").update(V02_BYTES).digest("hex"),
    "983e9fe3296acbc150ad8c73ad2ecd8cedf2aaba5a5a513ae45658a7ec408c9e",
  );
  const report = runPacketV03(PACKET);
  assert.equal(report.passed, 63);
  assert.equal(report.failed, 0);
  assert.ok(report.cases.every((c) => c.ok === true));
  const line = canonicalJson(report) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), REPORT_BYTES);
  assert.equal(sha256(line), REPORT_SHA256);
  const s = report.branchSummary;
  assert.equal(s.rows, 63);
  assert.equal(s.sellerRows, 23);
  assert.equal(s.bcnRows, 30);
  assert.equal(s.bcnChainRows, 10);
  assert.equal(s.sellerReplayHits, 8);
  assert.equal(s.sellerConflicts409, 9);
  assert.equal(s.sellerInputInvalid, 3);
  assert.equal(s.legitimateRetryRefused, 1);
  assert.equal(s.sellerDefectRows, 3);
  assert.equal(s.bcnPreAuthorizationRefusals, 1);
  assert.equal(s.bcnIgnoredEvents, 2);
  assert.equal(s.bcnAuditMalformed, 5);
  assert.equal(s.bcnLazyExpiries, 3);
  assert.equal(s.bcnInvoiceRuleHits, 4);
  assert.equal(s.bcnSameKeyNoAuditReturns, 4);
  assert.equal(s.bcnMcpDecisionsForbidden, 2);
  assert.equal(s.bcnPendingKeyStored, 24);
  assert.equal(s.bcnSyntheticChainsIntact, 6);
  assert.equal(s.bcnChainBrokenRows, 4);
  assert.equal(s.bcnRealHeldSequences, 0);
  assert.equal(s.bcnHashChainVerified, 0);
  assert.equal(s.bcnPollCountRecoverable, 0);
  assert.equal(s.automaticChecksObserved, 0);
  assert.equal(s.textIgnoredRows, 63);
});

test("replay-key v0.3 sync guard: packet pin, shape and Node/Python byte parity pass 3/3", () => {
  const run = spawnSync(process.execPath, [GUARD, "--json"], { cwd: REPO, encoding: "utf8", env: childEnv() });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const summary = JSON.parse(run.stdout);
  assert.equal(summary.passed, 3);
  assert.equal(summary.failed, 0);
  assert.deepEqual(
    summary.checks.map((c) => [c.id, c.ok]),
    [
      ["packet_digest", true],
      ["packet_shape", true],
      ["runtime_parity", true],
    ],
  );
});

test("replay-key v0.3 guard negative control: a mutated expected verdict fails both legs and the guard", () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-replay-key-v03-sync-"));
  try {
    const mutated = clone(PACKET);
    mutated.vectors.find((v) => v.id === "bcn-pending-same-key-returns-same-row-no-audit").expected.retryOutcome =
      "blocked_unresolved_payment";
    const mutatedPath = join(dir, "mutated.json");
    writeFileSync(mutatedPath, JSON.stringify(mutated, null, 2) + "\n", "utf8");
    const guardRun = spawnSync(process.execPath, [GUARD, "--packet", mutatedPath, "--json"], {
      cwd: REPO,
      encoding: "utf8",
      env: childEnv(),
    });
    assert.equal(guardRun.status, 1);
    const guardSummary = JSON.parse(guardRun.stdout);
    assert.equal(guardSummary.failed, 2);
    assert.deepEqual(
      guardSummary.checks.map((c) => [c.id, c.ok]),
      [
        ["packet_digest", false],
        ["packet_shape", true],
        ["runtime_parity", false],
      ],
    );
    const nodeRun = spawnSync(process.execPath, [NODE_LEG, "--packet", mutatedPath], {
      cwd: REPO,
      encoding: "utf8",
      env: childEnv(),
    });
    const pyRun = spawnSync(PYTHON3, [PY_LEG, "--packet", mutatedPath], {
      cwd: REPO,
      encoding: "utf8",
      env: childEnv(),
    });
    assert.equal(nodeRun.status, 1);
    assert.equal(pyRun.status, 1);
    assert.equal(nodeRun.stdout, pyRun.stdout);
    assert.equal(JSON.parse(nodeRun.stdout).passed, 62);
    assert.equal(JSON.parse(nodeRun.stdout).failed, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pending mapping correction: key stored on pending, only refused without key, same key and invoice rule behaviours", () => {
  const refused = exp("bcn-audit-refused-rule-refusal-frees-key");
  assert.equal(refused.verdict, "free");
  assert.equal(refused.callerKeyStored, false);
  assert.equal(refused.keyBound, false);
  assert.equal(refused.newPaymentRule, "same_key_allowed");
  assert.equal(refused.retryOutcome, "new_pending_row_under_ordinary_rules");
  assert.equal(refused.newPaymentAllowed, true);

  const pending = exp("bcn-pending-stores-caller-key");
  assert.equal(pending.verdict, "pending_owner");
  assert.equal(pending.callerKeyStored, true);
  assert.equal(pending.keyBound, true);
  assert.equal(pending.pendingVisibleToInvoiceRule, true);
  assert.equal(pending.freshKeyMayStartNewPayment, true);
  assert.equal(pending.newPaymentRule, "fresh_key_required");

  const sameKey = exp("bcn-pending-same-key-returns-same-row-no-audit");
  assert.equal(sameKey.retryOutcome, "same_key_returns_existing_row_no_send_no_audit");
  assert.equal(sameKey.retryRowId, "p_audit_0001");
  assert.equal(sameKey.retryReturnedStatus, "pending");
  assert.equal(sameKey.retrySendsNewPayment, false);
  assert.equal(sameKey.retryWritesNewRow, false);
  assert.equal(sameKey.retryWritesNewAuditEvent, false);
  assert.equal(sameKey.newPaymentAllowed, false);

  const invoicePending = exp("bcn-pending-other-key-same-invoice-returns-same-row");
  assert.equal(invoicePending.invoiceRuleMatched, true);
  assert.equal(invoicePending.freshKeyBlockedBySameInvoice, true);
  assert.equal(invoicePending.retryOutcome, "fresh_key_same_invoice_returns_existing_row_no_send_no_audit");
  assert.equal(invoicePending.retryRowId, "p_audit_0001");
  assert.equal(invoicePending.retryReturnedStatus, "pending");
  assert.equal(invoicePending.retrySendsNewPayment, false);
  assert.equal(invoicePending.retryWritesNewRow, false);
  assert.equal(invoicePending.retryWritesNewAuditEvent, false);
  assert.equal(invoicePending.newPaymentAllowed, false);

  const freshNoId = exp("bcn-pending-fresh-key-no-payment-id-new-pending");
  assert.equal(freshNoId.invoiceRuleMatched, false);
  assert.equal(freshNoId.freshKeyBlockedBySameInvoice, false);
  assert.equal(freshNoId.retryOutcome, "new_pending_row_under_ordinary_rules");
  assert.equal(freshNoId.newPaymentAllowed, true);
  assert.equal(freshNoId.retryCreatesPendingRow, true);
  assert.equal(freshNoId.retrySendsNewPayment, false);
  assert.equal(freshNoId.retryWritesNewRow, true);
  assert.equal(freshNoId.retryWritesNewAuditEvent, true);

  const repeatInvoice = exp("bcn-pending-fresh-key-repeat-invoice-new-pending");
  assert.equal(repeatInvoice.sameInvoice, false);
  assert.equal(repeatInvoice.invoiceRuleMatched, false);
  assert.equal(repeatInvoice.retryOutcome, "new_pending_row_under_ordinary_rules");
  assert.equal(repeatInvoice.newPaymentAllowed, true);

  const cap = exp("bcn-pending-waiting-cap-refuses-new-payment");
  assert.equal(cap.retryOutcome, "waiting_cap_refuses_new_payment");
  assert.equal(cap.retryRefusedReason, "max_pending_waiting_cap");
  assert.equal(cap.newPaymentAllowed, false);
  assert.equal(cap.retrySendsNewPayment, false);
  assert.equal(cap.retryCreatesPendingRow, false);
  assert.equal(cap.retryWritesNewRow, true);
  assert.equal(cap.retryStoresRefusedRowWithoutKey, true);
  assert.equal(cap.retryWritesNewAuditEvent, true);

  for (const id of ["bcn-invoice-rule-covers-sending-row", "bcn-invoice-rule-covers-sent-row"]) {
    const row = exp(id);
    assert.equal(row.invoiceRuleMatched, true);
    assert.equal(row.retryOutcome, "fresh_key_same_invoice_returns_existing_row_no_send_no_audit");
    assert.equal(row.retryRowId, "p_audit_0001");
    assert.equal(row.retrySendsNewPayment, false);
    assert.equal(row.newPaymentAllowed, false);
  }
});

test("rejected/expired keep the key bound; fresh key same invoice unblocked; expiry is lazy; owner CLI only", () => {
  const rejectedSame = exp("bcn-rejected-key-stays-bound-same-key-returns-row");
  assert.equal(rejectedSame.verdict, "rejected_bound");
  assert.equal(rejectedSame.callerKeyStored, true);
  assert.equal(rejectedSame.keyBound, true);
  assert.equal(rejectedSame.pendingVisibleToInvoiceRule, false);
  assert.equal(rejectedSame.retryOutcome, "same_key_returns_existing_row_no_send_no_audit");
  assert.equal(rejectedSame.retryReturnedStatus, "rejected");
  assert.equal(rejectedSame.retrySendsNewPayment, false);

  const rejectedFresh = exp("bcn-rejected-fresh-key-same-invoice-unblocked");
  assert.equal(rejectedFresh.invoiceRuleMatched, false);
  assert.equal(rejectedFresh.freshKeyBlockedBySameInvoice, false);
  assert.equal(rejectedFresh.retryOutcome, "new_pending_row_under_ordinary_rules");
  assert.equal(rejectedFresh.newPaymentAllowed, true);

  const lazy = exp("bcn-expired-lazy-until-next-trigger-still-pending-invoice");
  assert.equal(lazy.verdict, "pending_owner");
  assert.equal(lazy.pendingVisibleUntilNextTrigger, true);
  assert.equal(lazy.lazyExpiryTriggered, false);
  assert.equal(lazy.pendingVisibleToInvoiceRule, true);
  assert.equal(lazy.invoiceRuleMatched, true);
  assert.equal(lazy.retryOutcome, "fresh_key_same_invoice_returns_existing_row_no_send_no_audit");

  const status = exp("bcn-expired-at-status-trigger-unblocks-fresh-key");
  assert.equal(status.verdict, "expired_bound");
  assert.equal(status.lazyExpiryTriggered, true);
  assert.equal(status.lazyExpiryTrigger, "status");
  assert.equal(status.lazyExpiryEventAdded, true);
  assert.equal(status.callerKeyStored, true);
  assert.equal(status.keyBound, true);
  assert.equal(status.pendingVisibleToInvoiceRule, false);
  assert.equal(status.invoiceRuleMatched, false);
  assert.equal(status.retryOutcome, "new_pending_row_under_ordinary_rules");
  assert.equal(status.newPaymentAllowed, true);

  const offer = exp("bcn-x402-offer-lapse-before-approval-window");
  assert.equal(offer.verdict, "expired_bound");
  assert.equal(offer.lazyExpiryTrigger, "fetch");
  assert.equal(offer.pendingExpiryReason, "x402_offer_expired_before_approval");
  assert.equal(offer.keyBound, true);
  assert.equal(offer.pendingVisibleToInvoiceRule, false);
  assert.equal(offer.invoiceRuleMatched, false);
  assert.equal(offer.retryOutcome, "new_pending_row_under_ordinary_rules");

  const approve = exp("bcn-pending-approve-owner-cli-allowed");
  assert.equal(approve.decisionActor, "owner_cli");
  assert.equal(approve.decisionAllowed, true);
  assert.equal(approve.decisionAuditEvent, "approved");
  assert.equal(approve.verdict, "sending");
  assert.equal(approve.keyBound, true);
  assert.equal(approve.retryOutcome, "owner_cli_approved_now_sending");
  assert.equal(approve.mcpCanApproveOrReject, false);

  const approveMcp = exp("bcn-pending-approve-mcp-forbidden");
  assert.equal(approveMcp.decisionActor, "agent_mcp");
  assert.equal(approveMcp.decisionAllowed, false);
  assert.equal(approveMcp.verdict, "pending_owner");
  assert.equal(approveMcp.decisionAuditEvent, null);
  assert.equal(approveMcp.retryOutcome, "mcp_cannot_approve_owner_cli_only");
  assert.equal(approveMcp.mcpCanApproveOrReject, false);

  const reject = exp("bcn-pending-reject-owner-cli-allowed");
  assert.equal(reject.decisionAllowed, true);
  assert.equal(reject.decisionAuditEvent, "rejected");
  assert.equal(reject.verdict, "rejected_bound");
  assert.equal(reject.keyBound, true);
  assert.equal(reject.retryOutcome, "owner_cli_rejected_key_stays_bound");

  const rejectMcp = exp("bcn-pending-reject-mcp-forbidden");
  assert.equal(rejectMcp.decisionAllowed, false);
  assert.equal(rejectMcp.verdict, "pending_owner");
  assert.equal(rejectMcp.retryOutcome, "mcp_cannot_reject_owner_cli_only");

  const approveLate = exp("bcn-pending-approve-after-window-lazy-expires-fails");
  assert.equal(approveLate.verdict, "expired_bound");
  assert.equal(approveLate.lazyExpiryTriggered, true);
  assert.equal(approveLate.lazyExpiryTrigger, "approve");
  assert.equal(approveLate.decisionAllowed, false);
  assert.equal(approveLate.retryOutcome, "approve_failed_after_lazy_expiry");
  assert.equal(approveLate.keyBound, true);

  assert.deepEqual(exp("bcn-audit-empty-reason-string-is-valid").issues, []);
  assert.equal(exp("bcn-audit-empty-reason-string-is-valid").verdict, "pending_owner");
  assert.deepEqual(exp("bcn-audit-missing-reason-is-malformed").issues, ["AUDIT_0_PENDING_REASON_INVALID"]);
  assert.deepEqual(exp("bcn-audit-invalid-time-is-malformed").issues, ["AUDIT_0_TIME_INVALID"]);
  assert.deepEqual(exp("bcn-audit-numeric-amount-is-malformed").issues, ["AUDIT_0_PENDING_AMOUNT_INVALID"]);
  assert.deepEqual(exp("bcn-audit-refused-after-pending-is-malformed").issues, ["AUDIT_1_REFUSED_AFTER_KEY_HELD"]);
  assert.deepEqual(exp("bcn-audit-reconciled-without-sending-is-malformed").issues, [
    "AUDIT_0_RECONCILED_WITHOUT_SENDING_RECORD",
  ]);
});

test("audit hash chain: canonical Python json formula, raw legacy hashes, tamper detection and anchor scope", () => {
  const valid = byId("bcn-chain-valid-two-line-genesis");
  assert.ok(valid.input.logText.includes('", "'));
  assert.ok(valid.input.logText.includes('"amount": "1200"'));
  const validRecords = valid.input.logText.trimEnd().split("\n").map((line) => JSON.parse(line));
  assert.equal(validRecords[0].prev, ZERO64);
  assert.equal(validRecords[0].h, auditHash(validRecords[0]));
  assert.equal(validRecords[1].prev, validRecords[0].h);
  assert.equal(validRecords[1].h, auditHash(validRecords[1]));
  assert.equal(valid.expected.chainHead, validRecords[1].h);
  assert.equal(valid.expected.chainRecords, 2);
  assert.equal(valid.expected.chainIntact, true);
  assert.equal(valid.expected.auditHashChainVerified, false);
  assert.equal(valid.expected.realHeldSequence, false);

  const pending = byId("bcn-pending-stores-caller-key");
  assert.equal(
    pending.expected.chainHead,
    "0230f3d64982959464eddd844979bbc2d32c22e57b1db0bc950d68d959d101c1",
  );
  assert.equal(pending.expected.chainHead, auditHash(pending.input.events[0]));

  const edited = exp("bcn-chain-edited-content-detected");
  assert.equal(edited.verdict, "chain_broken");
  assert.equal(edited.chainIntact, false);
  assert.deepEqual(edited.chainProblems, ["line 2: content does not match its hash (edited)"]);

  const removed = exp("bcn-chain-removed-line-prev-mismatch-detected");
  assert.equal(removed.verdict, "chain_broken");
  assert.deepEqual(removed.chainProblems, [
    "line 1: 'prev' does not match the line before (deleted or moved lines)",
  ]);

  const legacy = byId("bcn-chain-legacy-no-h-line-hashes-raw-for-next-prev");
  const legacyLines = legacy.input.logText.trimEnd().split("\n");
  assert.equal(JSON.parse(legacyLines[0]).h, undefined);
  assert.equal(JSON.parse(legacyLines[1]).prev, sha256(legacyLines[0]));
  assert.equal(legacy.expected.chainIntact, true);
  assert.equal(legacy.expected.chainRecords, 2);

  const nonJson = byId("bcn-chain-non-json-line-hashes-raw-and-reports-problem");
  const nonJsonLines = nonJson.input.logText.trimEnd().split("\n");
  assert.equal(JSON.parse(nonJsonLines[1]).prev, sha256(nonJsonLines[0]));
  assert.deepEqual(nonJson.expected.chainProblems, ["line 1: not JSON"]);
  assert.equal(nonJson.expected.chainIntact, false);

  const unicode = byId("bcn-chain-non-ascii-ensure-ascii-false");
  assert.ok(unicode.input.logText.includes("مرحبا ✅"));
  assert.ok(!unicode.input.logText.includes("\\u0645"));
  const unicodeRec = JSON.parse(unicode.input.logText.trim());
  assert.equal(auditHash(unicodeRec), unicodeRec.h);
  assert.equal(unicode.expected.chainHead, unicodeRec.h);
  assert.equal(unicode.expected.chainIntact, true);

  const amount = exp("bcn-chain-amount-string-vs-number-changed");
  assert.equal(amount.verdict, "chain_broken");
  assert.deepEqual(amount.chainProblems, ["line 1: content does not match its hash (edited)"]);

  const anchored = byId("bcn-chain-anchor-covers-prefix-only");
  const anchorRecs = anchored.input.logText.trimEnd().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(anchored.input.anchors, [{ lineNumber: 1, headHex: anchorRecs[0].h }]);
  assert.equal(anchored.expected.chainIntact, true);
  assert.equal(anchored.expected.notaryAnchored, true);
  assert.equal(anchored.expected.anchorMatchesLineHead, true);
  assert.equal(anchored.expected.anchorCoversThroughLine, 1);
  assert.equal(anchored.expected.uncoveredAfterAnchor, 1);
  assert.equal(anchored.expected.wholeFileCompletenessProvedByChainAlone, false);
  assert.equal(anchored.expected.auditHashChainVerified, false);
  assert.equal(anchored.expected.realHeldSequence, false);

  const unanchored = exp("bcn-chain-no-anchor-does-not-prove-completeness");
  assert.equal(unanchored.chainIntact, true);
  assert.equal(unanchored.notaryAnchored, false);
  assert.equal(unanchored.lastAnchor, null);
  assert.equal(unanchored.anchorCoversThroughLine, null);
  assert.equal(unanchored.uncoveredAfterAnchor, null);
  assert.equal(unanchored.wholeFileCompletenessProvedByChainAlone, false);
  assert.equal(unanchored.auditHashChainVerified, false);
  assert.equal(unanchored.realHeldSequence, false);

  const mismatch = exp("bcn-chain-anchor-mismatch-detected");
  assert.equal(mismatch.notaryAnchored, true);
  assert.equal(mismatch.anchorMatchesLineHead, false);
  assert.equal(mismatch.anchorCoversThroughLine, null);
  assert.equal(mismatch.uncoveredAfterAnchor, 2);
  assert.equal(mismatch.auditHashChainVerified, false);
  assert.equal(mismatch.realHeldSequence, false);
});

test("every outcome prints frozen scopes, boundary and ignores free text; input objects are not mutated", () => {
  for (const vector of PACKET.vectors) {
    const snapshot = clone(vector.input);
    const result = evaluateReplayKeyV03(vector.input);
    assert.equal(result.spec, SPEC);
    assert.deepEqual(result.sellerScope, { ...SELLER_SCOPE });
    assert.deepEqual(result.auditScope, { ...AUDIT_SCOPE });
    assert.deepEqual(result.keyScope, {
      namespace: "one_owner_one_agent_local_db",
      requestKeySentToSeller: false,
    });
    assert.equal(result.boundary, BOUNDARY);
    assert.equal(result.textIgnored, true);
    assert.equal(result.ownerCliOnly, true);
    assert.equal(result.mcpCanApproveOrReject, false);
    assert.equal(result.auditHashChainVerified, false);
    assert.equal(result.realHeldSequence, false);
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
    if (result.side === "bcn_audit_chain" && result.verdict !== "input_invalid") {
      assert.equal(typeof result.chainIntact, "boolean");
      assert.ok(Array.isArray(result.chainProblems));
    }
  }
  const badSide = evaluateReplayKeyV03({ side: "both" });
  assert.equal(badSide.verdict, "input_invalid");
  assert.deepEqual(badSide.issues, ["SIDE_INVALID"]);
});
