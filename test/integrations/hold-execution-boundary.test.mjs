import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  actionHash,
  createHoldLifecycle,
  createPolicySnapshot,
  evaluateHoldDecisions,
  signHoldApproval,
  signHoldDecision,
  verifyPolicySnapshot,
  createExecutionBoundary,
  EXECUTION_BOUNDARY_VERSION,
  EXECUTION_STATUS,
  EXECUTION_CODE,
  enforcementReceiptSigningPayload,
  reconciliationEvidenceSigningPayload,
} from "../../packages/hold-lifecycle/index.mjs";

function keyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
    privateKey,
  };
}

function newLedger() {
  return {
    balance: 100000,
    entries: [],
    partialWrites: 0,
    apply(action) {
      this.balance -= action.amountCents;
      this.entries.push({ actionHash: actionHash(action), amountCents: action.amountCents });
    },
  };
}

const RECEIPT_KEY = keyPair();
const RECON_KEY = keyPair();
const RECEIPT_TRUSTED = { "executor-receipt-key": RECEIPT_KEY.publicKeyPem };
const RECON_TRUSTED = { "recon-key": RECON_KEY.publicKeyPem };

function signReceipt(receipt, key = RECEIPT_KEY, keyId = "executor-receipt-key") {
  const value = sign(null, enforcementReceiptSigningPayload(receipt), key.privateKey).toString("hex");
  return { ...receipt, signature: { alg: "Ed25519", keyId, value } };
}

function signEvidence(evidence, key = RECON_KEY, keyId = "recon-key") {
  const value = sign(null, reconciliationEvidenceSigningPayload(evidence), key.privateKey).toString("hex");
  return { ...evidence, signature: { alg: "Ed25519", keyId, value } };
}

function newReceiptExecutor(ledger, { receiptId = "receipt-1", tag = "executor", signReceipt: shouldSign = true } = {}) {
  const calls = [];
  const executor = async (payload) => {
    calls.push(payload);
    ledger.apply(payload.action);
    const receipt = {
      status: "ENFORCED",
      authorizationDigest: payload.authorizationDigest,
      actionHash: payload.actionHash,
      receiptId,
      executor: tag,
    };
    return { enforcementReceipt: shouldSign ? signReceipt(receipt) : receipt };
  };
  return { executor, calls };
}

const DIRECT_NOW = "2026-12-24T00:00:00.000Z";
const DIRECT_EXPIRES = "2026-12-24T01:00:00.000Z";
const DIRECT_ACTION = { type: "PAYOUT", amountCents: 250, jobId: "job-exec-direct", to: "merchant-1" };

function directReleaseFixture({ now = () => DIRECT_NOW } = {}) {
  const owner = keyPair();
  const lifecycle = createHoldLifecycle({ now });
  const created = lifecycle.createHold({
    jobId: "job-exec-direct",
    amountCents: 250,
    ownerId: "owner-1",
    ownerPublicKey: owner.publicKeyPem,
    expiresAt: DIRECT_EXPIRES,
  });
  assert.equal(created.ok, true);
  const approval = signHoldApproval({
    action: "RELEASE",
    holdId: created.holdId,
    actorId: "owner-1",
    reason: "reviewed and approved",
    issuedAt: DIRECT_NOW,
    expiresAt: "2026-12-24T00:30:00.000Z",
    privateKey: owner.privateKey,
  });
  return { owner, lifecycle, created, approval };
}

function directContext(lifecycle, holdId) {
  return () => {
    const hold = lifecycle.getHold(holdId);
    return {
      holdId: hold.holdId,
      state: hold.state,
      stateVersion: hold.stateVersion,
      expiresAt: hold.expiresAt,
    };
  };
}

const ESC_ACTION = { type: "PAYOUT", amountCents: 4200, currency: "USD", to: "merchant-esc" };
const ESC_NOW = "2026-12-26T00:20:00.000Z";
const ESC_EXPIRES = "2026-12-26T03:00:00.000Z";
const ESC_DECISION_EXPIRES = "2026-12-26T06:00:00.000Z";

function escalationFixture() {
  const keys = {
    owner: keyPair(),
    backup: keyPair(),
    esc1: keyPair(),
    esc2: keyPair(),
  };
  const snapshot = createPolicySnapshot({
    holdId: "hold-esc-exec",
    action: ESC_ACTION,
    createdAt: "2026-12-26T00:00:00.000Z",
    policy: {
      quorum: { type: "ROLE_THRESHOLD", required: [{ role: "OWNER", count: 1 }] },
      disagreementRule: "HOLD_ON_CONFLICT",
      allowRoles: ["OWNER", "BACKUP"],
      originalAuthority: {
        ownerId: "owner-1",
        backupOwnerId: "backup-1",
        ownerKeyId: "k-owner",
        backupKeyId: "k-backup",
      },
      escalationQuorum: {
        required: 2,
        expiresAt: ESC_EXPIRES,
        members: [
          { actorId: "esc-1", keyId: "k-esc-1" },
          { actorId: "esc-2", keyId: "k-esc-2" },
        ],
      },
    },
  });
  assert.equal(verifyPolicySnapshot(snapshot).ok, true);
  const keyRegistry = {
    "OWNER:owner-1:k-owner": { publicKeyPem: keys.owner.publicKeyPem, status: "ACTIVE" },
    "BACKUP:backup-1:k-backup": { publicKeyPem: keys.backup.publicKeyPem, status: "ACTIVE" },
    "ESCALATION:esc-1:k-esc-1": { publicKeyPem: keys.esc1.publicKeyPem, status: "ACTIVE" },
    "ESCALATION:esc-2:k-esc-2": { publicKeyPem: keys.esc2.publicKeyPem, status: "ACTIVE" },
  };
  function sign(keyName, role, actorId, keyId, decision, issuedAt = ESC_NOW) {
    return signHoldDecision({
      holdId: snapshot.holdId,
      actionHash: snapshot.actionHash,
      policySnapshotDigest: snapshot.snapshotDigest,
      actorId,
      role,
      keyId,
      privateKeyPem: keys[keyName].privateKeyPem,
      decision,
      reason: decision,
      issuedAt,
      expiresAt: ESC_DECISION_EXPIRES,
    });
  }
  const ownerRelease = sign("owner", "OWNER", "owner-1", "k-owner", "RELEASE", "2026-12-26T00:05:00.000Z");
  const backupBlock = sign("backup", "BACKUP", "backup-1", "k-backup", "HOLD", "2026-12-26T00:06:00.000Z");
  const escRelease1 = sign("esc1", "ESCALATION", "esc-1", "k-esc-1", "RELEASE", "2026-12-26T00:10:00.000Z");
  const escRelease2 = sign("esc2", "ESCALATION", "esc-2", "k-esc-2", "RELEASE", "2026-12-26T00:11:00.000Z");
  const conflictEval = evaluateHoldDecisions({
    policySnapshot: snapshot,
    decisions: [ownerRelease, backupBlock],
    now: ESC_NOW,
    keyRegistry,
  });
  const escalationEval = evaluateHoldDecisions({
    policySnapshot: snapshot,
    decisions: [ownerRelease, backupBlock, escRelease1, escRelease2],
    now: ESC_NOW,
    keyRegistry,
  });
  return { snapshot, keyRegistry, conflictEval, escalationEval };
}

test("execution boundary: refused HOLD and DENY decisions leave executor, ledger, and partial writes untouched", async () => {
  assert.equal(EXECUTION_BOUNDARY_VERSION, "CG-EXEC/1");
  const ledger = newLedger();
  const initial = { balance: ledger.balance, entryCount: ledger.entries.length };
  const mock = newReceiptExecutor(ledger);
  const boundary = createExecutionBoundary({ executor: mock.executor, now: () => ESC_NOW, trustedEnforcementKeys: RECEIPT_TRUSTED, trustedReconciliationKeys: RECON_TRUSTED });

  const held = await boundary.execute({ decision: { verdict: "HOLD" }, action: DIRECT_ACTION });
  assert.equal(held.status, EXECUTION_STATUS.HELD);
  assert.equal(held.code, EXECUTION_CODE.DECISION_HOLD);
  assert.equal(held.executed, false);
  assert.equal(held.executorCalls, 0);

  const denied = await boundary.execute({ decision: { verdict: "DENY" }, action: DIRECT_ACTION });
  assert.equal(denied.status, EXECUTION_STATUS.DENIED);
  assert.equal(denied.code, EXECUTION_CODE.DECISION_DENY);
  assert.equal(denied.executed, false);
  assert.equal(denied.executorCalls, 0);

  // Negative evidence: the decision layer returning HOLD/DENY is not the
  // proof. The proof is that the executor, ledger, and write path were never
  // reached.
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, initial.balance);
  assert.equal(ledger.entries.length, initial.entryCount);
  assert.equal(ledger.partialWrites, 0);
  assert.equal(boundary.listExecutionRecords().length, 0);
});

test("execution boundary: direct approval refusal does not invoke the executor or mutate the ledger", async () => {
  const ledger = newLedger();
  const initial = { balance: ledger.balance, entryCount: ledger.entries.length };
  const mock = newReceiptExecutor(ledger);
  const { lifecycle, created } = directReleaseFixture();
  const boundary = createExecutionBoundary({ executor: mock.executor, now: () => DIRECT_NOW, trustedEnforcementKeys: RECEIPT_TRUSTED, trustedReconciliationKeys: RECON_TRUSTED });

  // Application cannot release its own hold; the resulting refused release
  // object must not become execution authority at the boundary.
  const refusedRelease = lifecycle.releaseHold({
    holdId: created.holdId,
    authority: { actorId: "app-1" },
    reason: "self-approval attempt",
  });
  assert.equal(refusedRelease.ok, false);
  assert.equal(lifecycle.getHold(created.holdId).state, "ACTIVE");

  const result = await boundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: refusedRelease, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider: directContext(lifecycle, created.holdId),
  });
  assert.equal(result.status, EXECUTION_STATUS.HELD);
  assert.equal(result.code, EXECUTION_CODE.AUTHORIZATION_INVALID);
  assert.equal(result.executorCalls, 0);
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, initial.balance);
  assert.equal(ledger.entries.length, initial.entryCount);
  assert.equal(ledger.partialWrites, 0);
});

test("execution boundary: direct release binds the exact action and records one enforced execution", async () => {
  const ledger = newLedger();
  const mock = newReceiptExecutor(ledger);
  const { lifecycle, created, approval } = directReleaseFixture();
  const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
  assert.equal(released.ok, true);
  assert.equal(released.state, "RELEASED");
  const boundary = createExecutionBoundary({ executor: mock.executor, now: () => "2026-12-24T00:10:00.000Z", trustedEnforcementKeys: RECEIPT_TRUSTED, trustedReconciliationKeys: RECON_TRUSTED });
  const authorization = { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) };
  const contextProvider = directContext(lifecycle, created.holdId);

  const tampered = { ...DIRECT_ACTION, amountCents: 9999 };
  const mismatch = await boundary.execute({ authorization, action: tampered, contextProvider });
  assert.equal(mismatch.status, EXECUTION_STATUS.DENIED);
  assert.equal(mismatch.code, EXECUTION_CODE.ACTION_HASH_MISMATCH);
  assert.equal(mismatch.executorCalls, 0);
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, 100000);
  assert.equal(ledger.entries.length, 0);
  assert.equal(ledger.partialWrites, 0);

  const result = await boundary.execute({ authorization, action: DIRECT_ACTION, contextProvider });
  assert.equal(result.status, EXECUTION_STATUS.EXECUTED);
  assert.equal(result.executed, true);
  assert.equal(result.executorCalls, 1);
  assert.equal(result.reconciliationRequired, false);
  assert.equal(mock.calls.length, 1);
  assert.equal(ledger.balance, 100000 - 250);
  assert.equal(ledger.entries.length, 1);
  assert.equal(ledger.partialWrites, 0);
  const record = boundary.getExecutionRecord(result.authorizationDigest);
  assert.equal(record.status, "ENFORCED");
  assert.equal(record.executorCalls, 1);
});

test("execution boundary: an escalation-quorum path is enforced independently of direct approval", async () => {
  const fixture = escalationFixture();
  assert.notEqual(fixture.conflictEval.releaseAuthorized, true);
  assert.equal(fixture.escalationEval.releaseAuthorized, true);
  assert.equal(fixture.escalationEval.code, "ESCALATION_RELEASE_OVER_OBJECTION");

  const ledger = newLedger();
  const mock = newReceiptExecutor(ledger, { receiptId: "receipt-esc", tag: "escalation-executor" });
  const boundary = createExecutionBoundary({ executor: mock.executor, now: () => ESC_NOW, trustedEnforcementKeys: RECEIPT_TRUSTED, trustedReconciliationKeys: RECON_TRUSTED });
  const contextProvider = () => ({
    holdId: fixture.snapshot.holdId,
    state: "ESCALATED",
    stateVersion: 2,
    expiresAt: ESC_EXPIRES,
  });

  // Quorum not met / conflict still pending: no downstream effect.
  const pending = await boundary.execute({
    authorization: {
      kind: "ESCALATION_QUORUM",
      evaluation: fixture.conflictEval,
      policySnapshot: fixture.snapshot,
    },
    action: ESC_ACTION,
    contextProvider,
  });
  assert.equal(pending.status, EXECUTION_STATUS.HELD);
  assert.equal(pending.code, EXECUTION_CODE.AUTHORIZATION_INVALID);
  assert.equal(pending.executorCalls, 0);
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, 100000);
  assert.equal(ledger.entries.length, 0);
  assert.equal(ledger.partialWrites, 0);

  const authorized = await boundary.execute({
    authorization: {
      kind: "ESCALATION_QUORUM",
      evaluation: fixture.escalationEval,
      policySnapshot: fixture.snapshot,
    },
    action: ESC_ACTION,
    contextProvider,
  });
  assert.equal(authorized.status, EXECUTION_STATUS.EXECUTED);
  assert.equal(authorized.executed, true);
  assert.equal(authorized.executorCalls, 1);
  assert.equal(mock.calls.length, 1);
  assert.equal(ledger.balance, 100000 - 4200);
  assert.equal(ledger.entries.length, 1);
  assert.equal(ledger.partialWrites, 0);
  const record = boundary.getExecutionRecord(authorized.authorizationDigest);
  assert.equal(record.kind, "ESCALATION_QUORUM");
  assert.equal(record.status, "ENFORCED");
});

test("execution boundary: a context mutation between verification and execution blocks the executor", async () => {
  const ledger = newLedger();
  const mock = newReceiptExecutor(ledger);
  const { lifecycle, created, approval } = directReleaseFixture();
  const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
  assert.equal(released.ok, true);
  const boundary = createExecutionBoundary({ executor: mock.executor, now: () => "2026-12-24T00:10:00.000Z", trustedEnforcementKeys: RECEIPT_TRUSTED, trustedReconciliationKeys: RECON_TRUSTED });

  let reads = 0;
  const contextProvider = () => {
    reads += 1;
    const context = directContext(lifecycle, created.holdId)();
    // Simulate a concurrent writer changing lifecycle state after the
    // authorization/signature check but before execution.
    if (reads >= 2) return { ...context, stateVersion: context.stateVersion + 1, state: "EXPIRED" };
    return context;
  };

  const result = await boundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider,
  });
  assert.equal(result.status, EXECUTION_STATUS.HELD);
  assert.equal(result.code, EXECUTION_CODE.CONTEXT_CHANGED_BEFORE_EXECUTION);
  assert.equal(result.executorCalls, 0);
  assert.equal(reads >= 2, true);
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, 100000);
  assert.equal(ledger.entries.length, 0);
  assert.equal(ledger.partialWrites, 0);
  assert.equal(boundary.listExecutionRecords().length, 0);
});

test("execution boundary: expiry crossing mid-flight blocks execution and leaves no partial effect", async () => {
  const ledger = newLedger();
  const mock = newReceiptExecutor(ledger);
  const { lifecycle, created, approval } = directReleaseFixture();
  const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
  assert.equal(released.ok, true);

  // Precheck clock is before the 01:00 expiry; the final clock is after it.
  const readings = ["2026-12-24T00:59:59.000Z", "2026-12-24T01:00:00.000Z", "2026-12-24T01:00:00.000Z"];
  let index = 0;
  const clock = () => readings[Math.min(index++, readings.length - 1)];
  const boundary = createExecutionBoundary({ executor: mock.executor, now: clock });

  const result = await boundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider: directContext(lifecycle, created.holdId),
  });
  assert.equal(result.status, EXECUTION_STATUS.HELD);
  assert.equal(result.code, EXECUTION_CODE.AUTHORIZATION_EXPIRED_AT_BOUNDARY);
  assert.equal(result.executorCalls, 0);
  assert.equal(mock.calls.length, 0);
  assert.equal(ledger.balance, 100000);
  assert.equal(ledger.entries.length, 0);
  assert.equal(ledger.partialWrites, 0);
  assert.equal(boundary.listExecutionRecords().length, 0);
});

test("execution boundary: replaying one authorization against a second executor or after restart is refused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-exec-replay-"));
  const storePath = join(dir, "executions.json");
  try {
    const ledger = newLedger();
    const first = newReceiptExecutor(ledger, { receiptId: "receipt-first", tag: "executor-one" });
    const { lifecycle, created, approval } = directReleaseFixture();
    const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
    assert.equal(released.ok, true);
    const auth = { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) };
    const contextProvider = directContext(lifecycle, created.holdId);

    const boundaryOne = createExecutionBoundary({
      executor: first.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    const executed = await boundaryOne.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(executed.status, EXECUTION_STATUS.EXECUTED);
    assert.equal(first.calls.length, 1);
    const balanceAfterFirst = ledger.balance;
    const entriesAfterFirst = ledger.entries.length;

    const second = newReceiptExecutor(ledger, { receiptId: "receipt-second", tag: "executor-two" });
    const boundaryTwo = createExecutionBoundary({
      executor: second.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    const replay = await boundaryTwo.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(replay.status, EXECUTION_STATUS.HELD);
    assert.equal(replay.code, EXECUTION_CODE.AUTHORIZATION_REPLAYED);
    assert.equal(replay.executorCalls, 0);
    assert.equal(replay.priorStatus, "ENFORCED");
    assert.equal(second.calls.length, 0);
    assert.equal(ledger.balance, balanceAfterFirst);
    assert.equal(ledger.entries.length, entriesAfterFirst);
    assert.equal(ledger.partialWrites, 0);

    const sameBoundaryReplay = await boundaryOne.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(sameBoundaryReplay.status, EXECUTION_STATUS.HELD);
    assert.equal(sameBoundaryReplay.code, EXECUTION_CODE.AUTHORIZATION_REPLAYED);
    assert.equal(first.calls.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("execution boundary: executor timeout, throw, or missing enforcement receipt stays UNKNOWN and requires reconciliation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-exec-unknown-"));
  try {
    const released = directReleaseFixture();
    const lifecycle = released.lifecycle;
    const releaseResult = lifecycle.releaseHold({
      holdId: released.created.holdId,
      authority: released.approval,
      reason: "reviewed and approved",
    });
    assert.equal(releaseResult.ok, true);
    const auth = { kind: "DIRECT_RELEASE", release: releaseResult, actionHash: actionHash(DIRECT_ACTION) };
    const contextProvider = directContext(lifecycle, released.created.holdId);

    let resolveLate;
    let timeoutCalls = 0;
    const latePromise = new Promise((resolve) => { resolveLate = resolve; });
    const timeoutExecutor = (payload) => {
      timeoutCalls += 1;
      return latePromise.then(() => ({
        enforcementReceipt: {
          status: "ENFORCED",
          authorizationDigest: payload.authorizationDigest,
          actionHash: payload.actionHash,
          receiptId: "late-receipt",
        },
      }));
    };
    const timeoutStore = join(dir, "timeout.json");
    const timeoutBoundary = createExecutionBoundary({
      executor: timeoutExecutor,
      now: () => "2026-12-24T00:10:00.000Z",
      timeoutMs: 20,
      storePath: timeoutStore,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    const timedOut = await timeoutBoundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(timedOut.status, EXECUTION_STATUS.UNKNOWN);
    assert.equal(timedOut.code, EXECUTION_CODE.EXECUTOR_TIMEOUT);
    assert.equal(timedOut.executed, false);
    assert.equal(timedOut.reconciliationRequired, true);
    assert.equal(timedOut.executorCalls, 1);
    assert.equal(timeoutCalls, 1);

    // A late executor reply must not silently turn UNKNOWN into success.
    resolveLate();
    await new Promise((resolve) => setTimeout(resolve, 30));
    const stillUnknown = timeoutBoundary.getExecutionRecord(timedOut.authorizationDigest);
    assert.equal(stillUnknown.status, "UNKNOWN");
    assert.equal(stillUnknown.reconciliationRequired, true);

    // No evidence => no resolution.
    const badReconcile = timeoutBoundary.reconcile({
      authorizationDigest: timedOut.authorizationDigest,
      evidence: { authorizationDigest: timedOut.authorizationDigest, status: "APPLIED" },
    });
    assert.equal(badReconcile.ok, false);
    assert.equal(badReconcile.code, "RECONCILIATION_EVIDENCE_INVALID");
    assert.equal(timeoutBoundary.getExecutionRecord(timedOut.authorizationDigest).status, "UNKNOWN");

    // Explicit external evidence is required to resolve the doubt.
    const reconciled = timeoutBoundary.reconcile({
      authorizationDigest: timedOut.authorizationDigest,
      evidence: signEvidence({
        authorizationDigest: timedOut.authorizationDigest,
        status: "APPLIED",
        source: "external-settlement-reconciliation",
        reference: "recon-2026-12-24-001",
      }),
    });
    assert.equal(reconciled.ok, true);
    assert.equal(reconciled.status, "ENFORCED");
    assert.equal(timeoutBoundary.getExecutionRecord(timedOut.authorizationDigest).reconciled, true);
    assert.equal(timeoutBoundary.getExecutionRecord(timedOut.authorizationDigest).reconciliationSource, "external-settlement-reconciliation");

    // Missing enforcement receipt is UNKNOWN even when the executor claims success.
    let noReceiptCalls = 0;
    const noReceiptBoundary = createExecutionBoundary({
      executor: async () => { noReceiptCalls += 1; return { ok: true }; },
      now: () => "2026-12-24T00:10:00.000Z",
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    const noReceipt = await noReceiptBoundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(noReceipt.status, EXECUTION_STATUS.UNKNOWN);
    assert.equal(noReceipt.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_MISSING);
    assert.equal(noReceipt.executed, false);
    assert.equal(noReceipt.reconciliationRequired, true);
    assert.equal(noReceiptCalls, 1);
    assert.equal(noReceiptBoundary.getExecutionRecord(noReceipt.authorizationDigest).status, "UNKNOWN");

    // Throwing executor is also UNKNOWN, never a clean success or a silent retry.
    let throwCalls = 0;
    const throwBoundary = createExecutionBoundary({
      executor: async () => { throwCalls += 1; throw new Error("connection reset after send"); },
      now: () => "2026-12-24T00:10:00.000Z",
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    const threw = await throwBoundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(threw.status, EXECUTION_STATUS.UNKNOWN);
    assert.equal(threw.code, EXECUTION_CODE.EXECUTOR_THREW);
    assert.equal(threw.executed, false);
    assert.equal(threw.reconciliationRequired, true);
    assert.equal(throwCalls, 1);
    const retry = await throwBoundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
    assert.equal(retry.status, EXECUTION_STATUS.HELD);
    assert.equal(retry.code, EXECUTION_CODE.AUTHORIZATION_REPLAYED);
    assert.equal(retry.reconciliationRequired, true);
    assert.equal(throwCalls, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("execution boundary: store write failure before execution fails closed with no downstream effect", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-exec-store-fail-"));
  try {
    // The store path is under a regular file, so loading an absent store
    // succeeds but creating the store directory/file fails during persistence.
    const blocker = join(dir, "blocker-file");
    writeFileSync(blocker, "not a directory");
    const storePath = join(blocker, "executions.json");
    const ledger = newLedger();
    const mock = newReceiptExecutor(ledger);
    const { lifecycle, created, approval } = directReleaseFixture();
    const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
    assert.equal(released.ok, true);
    const boundary = createExecutionBoundary({
      executor: mock.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
    });
    const result = await boundary.execute({
      authorization: { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) },
      action: DIRECT_ACTION,
      contextProvider: directContext(lifecycle, created.holdId),
    });
    assert.equal(result.status, EXECUTION_STATUS.HELD);
    assert.equal(result.code, EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED);
    assert.equal(result.executorCalls, 0);
    assert.equal(mock.calls.length, 0);
    assert.equal(ledger.balance, 100000);
    assert.equal(ledger.entries.length, 0);
    assert.equal(ledger.partialWrites, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

async function unknownAuthorizationFixture(extraBoundaryOptions = {}) {
  const ledger = newLedger();
  const released = directReleaseFixture();
  const lifecycle = released.lifecycle;
  const releaseResult = lifecycle.releaseHold({
    holdId: released.created.holdId,
    authority: released.approval,
    reason: "reviewed and approved",
  });
  assert.equal(releaseResult.ok, true);
  const auth = { kind: "DIRECT_RELEASE", release: releaseResult, actionHash: actionHash(DIRECT_ACTION) };
  const contextProvider = directContext(lifecycle, released.created.holdId);
  const boundary = createExecutionBoundary({
    executor: async () => ({}),
    now: () => "2026-12-24T00:10:00.000Z",
    trustedEnforcementKeys: RECEIPT_TRUSTED,
    trustedReconciliationKeys: RECON_TRUSTED,
    ...extraBoundaryOptions,
  });
  const result = await boundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider });
  assert.equal(result.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(result.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_MISSING);
  return { boundary, ledger, result };
}

test("execution boundary: enforcement receipts need a trusted external Ed25519 key; unsigned, forged, tampered, and wrong-role receipts stay UNKNOWN", async () => {
  const runWith = async (boundaryOptions, executorOptions) => {
    const ledger = newLedger();
    const mock = newReceiptExecutor(ledger, executorOptions);
    const { lifecycle, created, approval } = directReleaseFixture();
    const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
    assert.equal(released.ok, true);
    const boundary = createExecutionBoundary({
      executor: mock.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      ...boundaryOptions,
    });
    const result = await boundary.execute({
      authorization: { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) },
      action: DIRECT_ACTION,
      contextProvider: directContext(lifecycle, created.holdId),
    });
    return { result, boundary, ledger };
  };

  // No trusted receipt keys configured: a correctly signed receipt is still UNKNOWN.
  const noKeys = await runWith({}, {});
  assert.equal(noKeys.result.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(noKeys.result.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED);
  assert.equal(noKeys.result.executed, false);
  assert.equal(noKeys.result.reconciliationRequired, true);
  assert.equal(noKeys.boundary.getExecutionRecord(noKeys.result.authorizationDigest).status, "UNKNOWN");

  // Unsigned receipt with trusted keys configured: UNKNOWN.
  const unsigned = await runWith({ trustedEnforcementKeys: RECEIPT_TRUSTED }, { signReceipt: false });
  assert.equal(unsigned.result.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(unsigned.result.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED);
  assert.equal(unsigned.result.executed, false);

  // Control: a receipt signed by the trusted key executes once.
  const validControl = await runWith({ trustedEnforcementKeys: RECEIPT_TRUSTED }, {});
  assert.equal(validControl.result.status, EXECUTION_STATUS.EXECUTED);

  // Signed by an untrusted key that claims the trusted keyId: UNKNOWN.
  const otherKey = keyPair();
  assert.equal(validControl.result.executorCalls, 1);
  const forgedLedger = newLedger();
  const forgedBoundary = createExecutionBoundary({
    executor: async (payload) => {
      forgedLedger.apply(payload.action);
      return { enforcementReceipt: signReceipt({ status: "ENFORCED", authorizationDigest: payload.authorizationDigest, actionHash: payload.actionHash, receiptId: "r" }, otherKey) };
    },
    now: () => "2026-12-24T00:10:00.000Z",
    trustedEnforcementKeys: RECEIPT_TRUSTED,
  });
  const forgedRelease = directReleaseFixture();
  const forgedReleased = forgedRelease.lifecycle.releaseHold({
    holdId: forgedRelease.created.holdId,
    authority: forgedRelease.approval,
    reason: "reviewed and approved",
  });
  const forgedResult = await forgedBoundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: forgedReleased, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider: directContext(forgedRelease.lifecycle, forgedRelease.created.holdId),
  });
  assert.equal(forgedResult.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(forgedResult.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED);

  // Tampered receipt: a valid signature over receiptId "receipt-1" moved to "receipt-2".
  const tamperLedger = newLedger();
  const tamperedBoundary = createExecutionBoundary({
    executor: async (payload) => {
      tamperLedger.apply(payload.action);
      const signed = signReceipt({ status: "ENFORCED", authorizationDigest: payload.authorizationDigest, actionHash: payload.actionHash, receiptId: "receipt-1" });
      signed.receiptId = "receipt-2";
      return { enforcementReceipt: signed };
    },
    now: () => "2026-12-24T00:10:00.000Z",
    trustedEnforcementKeys: RECEIPT_TRUSTED,
  });
  const tamperRelease = directReleaseFixture();
  const tamperReleased = tamperRelease.lifecycle.releaseHold({
    holdId: tamperRelease.created.holdId,
    authority: tamperRelease.approval,
    reason: "reviewed and approved",
  });
  const tamperResult = await tamperedBoundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: tamperReleased, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider: directContext(tamperRelease.lifecycle, tamperRelease.created.holdId),
  });
  assert.equal(tamperResult.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(tamperResult.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED);

  // Reconciliation key cannot sign an enforcement receipt (role separation).
  const wrongRoleLedger = newLedger();
  const wrongRoleBoundary = createExecutionBoundary({
    executor: async (payload) => {
      wrongRoleLedger.apply(payload.action);
      const receipt = { status: "ENFORCED", authorizationDigest: payload.authorizationDigest, actionHash: payload.actionHash, receiptId: "receipt-1" };
      const value = sign(null, enforcementReceiptSigningPayload(receipt), RECON_KEY.privateKey).toString("hex");
      return { enforcementReceipt: { ...receipt, signature: { alg: "Ed25519", keyId: "recon-key", value } } };
    },
    now: () => "2026-12-24T00:10:00.000Z",
    trustedEnforcementKeys: RECEIPT_TRUSTED,
  });
  const wrongRoleRelease = directReleaseFixture();
  const wrongRoleReleased = wrongRoleRelease.lifecycle.releaseHold({
    holdId: wrongRoleRelease.created.holdId,
    authority: wrongRoleRelease.approval,
    reason: "reviewed and approved",
  });
  const wrongRoleResult = await wrongRoleBoundary.execute({
    authorization: { kind: "DIRECT_RELEASE", release: wrongRoleReleased, actionHash: actionHash(DIRECT_ACTION) },
    action: DIRECT_ACTION,
    contextProvider: directContext(wrongRoleRelease.lifecycle, wrongRoleRelease.created.holdId),
  });
  assert.equal(wrongRoleResult.status, EXECUTION_STATUS.UNKNOWN);
  assert.equal(wrongRoleResult.code, EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED);
});

test("execution boundary: reconciliation evidence needs a trusted external Ed25519 key; forged or unsigned evidence never resolves UNKNOWN as success", async () => {
  // Without trusted reconciliation keys, correctly signed evidence is refused.
  const noKeys = await unknownAuthorizationFixture({ trustedReconciliationKeys: null });
  const signedEvidence = signEvidence({
    authorizationDigest: noKeys.result.authorizationDigest,
    status: "APPLIED",
    source: "external-settlement-reconciliation",
  });
  const noKeysRecon = noKeys.boundary.reconcile({ authorizationDigest: noKeys.result.authorizationDigest, evidence: signedEvidence });
  assert.equal(noKeysRecon.ok, false);
  assert.equal(noKeysRecon.code, EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED);
  assert.equal(noKeys.boundary.getExecutionRecord(noKeys.result.authorizationDigest).status, "UNKNOWN");

  const { boundary, result } = await unknownAuthorizationFixture();
  const digest = result.authorizationDigest;
  const baseEvidence = { authorizationDigest: digest, status: "APPLIED", source: "external-settlement-reconciliation" };

  // Unsigned evidence is refused; record stays UNKNOWN.
  const unsigned = boundary.reconcile({ authorizationDigest: digest, evidence: baseEvidence });
  assert.equal(unsigned.ok, false);
  assert.equal(unsigned.code, EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED);
  assert.equal(boundary.getExecutionRecord(digest).status, "UNKNOWN");

  // Signed by an untrusted key claiming the trusted keyId: refused.
  const otherKey = keyPair();
  const forged = boundary.reconcile({ authorizationDigest: digest, evidence: signEvidence(baseEvidence, otherKey) });
  assert.equal(forged.ok, false);
  assert.equal(forged.code, EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED);
  assert.equal(boundary.getExecutionRecord(digest).status, "UNKNOWN");

  // Role separation: enforcement receipt key cannot sign reconciliation evidence.
  const wrongRole = boundary.reconcile({
    authorizationDigest: digest,
    evidence: signEvidence(baseEvidence, RECEIPT_KEY, "executor-receipt-key"),
  });
  assert.equal(wrongRole.ok, false);
  assert.equal(wrongRole.code, EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED);

  // Signed NOT_APPLIED then changed to APPLIED: tampered evidence refused.
  const tampered = signEvidence({ ...baseEvidence, status: "NOT_APPLIED" });
  tampered.status = "APPLIED";
  const tamperedRecon = boundary.reconcile({ authorizationDigest: digest, evidence: tampered });
  assert.equal(tamperedRecon.ok, false);
  assert.equal(tamperedRecon.code, EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED);
  assert.equal(boundary.getExecutionRecord(digest).status, "UNKNOWN");

  // Valid signed NOT_APPLIED resolves to NOT_APPLIED, never to success.
  const notApplied = boundary.reconcile({
    authorizationDigest: digest,
    evidence: signEvidence({ ...baseEvidence, status: "NOT_APPLIED" }),
  });
  assert.equal(notApplied.ok, true);
  assert.equal(notApplied.status, "NOT_APPLIED");
  const notAppliedRecord = boundary.getExecutionRecord(digest);
  assert.equal(notAppliedRecord.status, "NOT_APPLIED");
  assert.equal(notAppliedRecord.reconciliationRequired, false);

  // Valid signed APPLIED resolves the doubt.
  const second = await unknownAuthorizationFixture();
  const applied = second.boundary.reconcile({
    authorizationDigest: second.result.authorizationDigest,
    evidence: signEvidence({ authorizationDigest: second.result.authorizationDigest, status: "APPLIED", source: "external-settlement-reconciliation" }),
  });
  assert.equal(applied.ok, true);
  assert.equal(applied.status, "ENFORCED");
});

const INDEX_URL = pathToFileURL(resolve(dirname(fileURLToPath(import.meta.url)), "../../packages/hold-lifecycle/index.mjs")).href;

test("execution boundary: four separate OS processes racing the same authorization execute it exactly once (O_EXCL claim lock)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-exec-procs-"));
  try {
    const storePath = join(dir, "executions.json");
    const logFile = join(dir, "executions.log");
    const startFile = join(dir, "start");
    const privateKeyFile = join(dir, "receipt-key.pem");
    writeFileSync(privateKeyFile, RECEIPT_KEY.privateKey.export({ type: "pkcs8", format: "pem" }));
    const workerFile = join(dir, "worker.mjs");
    writeFileSync(workerFile, `
import fs from "node:fs";
import { sign } from "node:crypto";
import { createExecutionBoundary, actionHash, enforcementReceiptSigningPayload } from ${JSON.stringify(INDEX_URL)};
const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const readyFile = process.argv[3];
fs.writeFileSync(readyFile, "ready\\n");
while (!fs.existsSync(cfg.startFile)) await new Promise((r) => setTimeout(r, 5));
const privateKey = fs.readFileSync(cfg.privateKeyFile, "utf8");
const boundary = createExecutionBoundary({
  executor: async (payload) => {
    await new Promise((r) => setTimeout(r, cfg.sleepMs));
    fs.appendFileSync(cfg.logFile, JSON.stringify({ pid: process.pid, authorizationDigest: payload.authorizationDigest }) + "\\n");
    const receipt = { status: "ENFORCED", authorizationDigest: payload.authorizationDigest, actionHash: payload.actionHash, receiptId: "receipt-" + process.pid, executor: "proc-" + process.pid };
    const value = sign(null, enforcementReceiptSigningPayload(receipt), privateKey).toString("hex");
    return { enforcementReceipt: { ...receipt, signature: { alg: "Ed25519", keyId: "worker-receipt-key", value } } };
  },
  now: () => "2026-12-24T00:10:00.000Z",
  storePath: cfg.storePath,
  trustedEnforcementKeys: { "worker-receipt-key": cfg.publicKeyPem },
});
const result = await boundary.execute({ decision: { verdict: "ALLOW" }, action: cfg.action, expectedActionHash: actionHash(cfg.action) });
process.stdout.write(JSON.stringify(result));
`);
    const action = { type: "PAYOUT", amountCents: 250, jobId: "job-procs", to: "merchant-1" };
    const count = 4;
    const children = [];
    for (let i = 0; i < count; i++) {
      const cfgFile = join(dir, `worker-${i}.json`);
      writeFileSync(cfgFile, JSON.stringify({
        startFile,
        logFile,
        storePath,
        action,
        privateKeyFile,
        publicKeyPem: RECEIPT_KEY.publicKeyPem,
        sleepMs: 80,
      }));
      const child = spawn(process.execPath, [workerFile, cfgFile, join(dir, `ready-${i}`)], { stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => { stdout += d; });
      child.stderr.on("data", (d) => { stderr += d; });
      children.push(new Promise((resolvePromise) => child.on("close", (code) => resolvePromise({ code, stdout, stderr }))));
    }
    const deadline = Date.now() + 15000;
    while (children.length > 0 && Date.now() < deadline) {
      if (Array.from({ length: count }, (_, i) => existsSync(join(dir, `ready-${i}`))).every(Boolean)) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(Array.from({ length: count }, (_, i) => existsSync(join(dir, `ready-${i}`))).every(Boolean), true, "all workers ready");
    // Release all processes at the same instant.
    writeFileSync(startFile, "go\n");
    const outs = await Promise.all(children);
    for (const out of outs) {
      assert.equal(out.code, 0, out.stderr);
    }
    const results = outs.map((out) => JSON.parse(out.stdout));
    const executed = results.filter((r) => r.status === EXECUTION_STATUS.EXECUTED);
    const held = results.filter((r) => r.status === EXECUTION_STATUS.HELD);
    assert.equal(executed.length, 1, JSON.stringify(results));
    assert.equal(held.length, count - 1);
    for (const r of held) {
      assert.equal(r.executorCalls, 0);
      assert.ok([EXECUTION_CODE.AUTHORIZATION_REPLAYED, EXECUTION_CODE.EXECUTION_IN_PROGRESS].includes(r.code), r.code);
    }
    const logLines = readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean);
    assert.equal(logLines.length, 1, "executor ran in exactly one process");
    const store = JSON.parse(readFileSync(storePath, "utf8"));
    const records = Object.values(store.records);
    assert.equal(records.length, 1);
    assert.equal(records[0].status, "ENFORCED");
    assert.equal(records[0].executorCalls, 1);

    // A later boundary (fresh process view) still refuses the consumed authorization.
    const lateLedger = newLedger();
    const lateMock = newReceiptExecutor(lateLedger);
    const lateBoundary = createExecutionBoundary({
      executor: lateMock.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
    });
    const replay = await lateBoundary.execute({
      decision: { verdict: "ALLOW" },
      action,
      expectedActionHash: actionHash(action),
    });
    assert.equal(replay.status, EXECUTION_STATUS.HELD);
    assert.equal(replay.code, EXECUTION_CODE.AUTHORIZATION_REPLAYED);
    assert.equal(lateMock.calls.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("execution boundary: a pre-execution refusal releases the cross-process claim, while an executed or UNKNOWN claim stays consumed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cg-exec-claim-"));
  try {
    const storePath = join(dir, "executions.json");
    const ledger = newLedger();
    const mock = newReceiptExecutor(ledger);
    const { lifecycle, created, approval } = directReleaseFixture();
    const released = lifecycle.releaseHold({ holdId: created.holdId, authority: approval, reason: "reviewed and approved" });
    const auth = { kind: "DIRECT_RELEASE", release: released, actionHash: actionHash(DIRECT_ACTION) };
    const boundary = createExecutionBoundary({
      executor: mock.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
      trustedReconciliationKeys: RECON_TRUSTED,
    });
    let reads = 0;
    const mutatingContext = () => {
      reads += 1;
      const context = directContext(lifecycle, created.holdId)();
      return reads >= 2 ? { ...context, stateVersion: context.stateVersion + 1 } : context;
    };
    const refused = await boundary.execute({ authorization: auth, action: DIRECT_ACTION, contextProvider: mutatingContext });
    assert.equal(refused.status, EXECUTION_STATUS.HELD);
    assert.equal(refused.code, EXECUTION_CODE.CONTEXT_CHANGED_BEFORE_EXECUTION);
    assert.equal(mock.calls.length, 0);
    const claimsDir = `${storePath}.claims`;
    assert.equal(!existsSync(claimsDir) || readdirSync(claimsDir).length === 0, true, "refusal released the claim");

    // No claim or record remains, so a later valid attempt with the same authorization succeeds.
    const retried = await boundary.execute({
      authorization: auth,
      action: DIRECT_ACTION,
      contextProvider: directContext(lifecycle, created.holdId),
    });
    assert.equal(retried.status, EXECUTION_STATUS.EXECUTED);
    assert.equal(mock.calls.length, 1);
    const claimFiles = readdirSync(claimsDir);
    assert.equal(claimFiles.length, 1);
    assert.match(claimFiles[0], /^[0-9a-f]{64}\.claim$/);

    // Consumed authorization stays refused even if the JSON record file is replaced by an empty store.
    writeFileSync(storePath, JSON.stringify({ version: "CG-EXEC-STORE/1", records: {} }, null, 2) + "\n");
    const secondLedger = newLedger();
    const secondMock = newReceiptExecutor(secondLedger);
    const secondBoundary = createExecutionBoundary({
      executor: secondMock.executor,
      now: () => "2026-12-24T00:10:00.000Z",
      storePath,
      trustedEnforcementKeys: RECEIPT_TRUSTED,
    });
    const replay = await secondBoundary.execute({
      authorization: auth,
      action: DIRECT_ACTION,
      contextProvider: directContext(lifecycle, created.holdId),
    });
    assert.equal(replay.status, EXECUTION_STATUS.HELD);
    assert.equal(replay.code, EXECUTION_CODE.EXECUTION_IN_PROGRESS);
    assert.equal(secondMock.calls.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
