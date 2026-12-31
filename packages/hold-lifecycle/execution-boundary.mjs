// CG-EXEC/1 — reference execution-enforcement boundary.
//
// The hold/escalation layers decide whether an action may be released. This
// module is the enforcement point that runs immediately before a downstream
// executor is invoked. It fails closed on any decision refusal, expired or
// replayed authorization, changed state/context, unavailable clock, missing
// enforcement receipt, or timeout. An executor result without an explicit
// enforcement receipt is UNKNOWN and requires reconciliation; it is never
// upgraded to success because a decision layer returned ALLOW.

import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { actionHash, canonicalJson, verifyPolicySnapshot } from "./policy-authority.mjs";
import { captureTemporalReading, parseInstantValue } from "./temporal-assurance.mjs";

export const EXECUTION_BOUNDARY_VERSION = "CG-EXEC/1";
export const EXECUTION_STORE_VERSION = "CG-EXEC-STORE/1";
export const ENFORCEMENT_RECEIPT_DOMAIN = "CGEXEC/1:ENFORCEMENT_RECEIPT";
export const RECONCILIATION_EVIDENCE_DOMAIN = "CGEXEC/1:RECONCILIATION_EVIDENCE";

export const EXECUTION_STATUS = Object.freeze({
  EXECUTED: "EXECUTED",
  DENIED: "DENIED",
  HELD: "HELD",
  UNKNOWN: "UNKNOWN",
});

export const EXECUTION_CODE = Object.freeze({
  ENFORCED: "ENFORCED",
  DECISION_DENY: "DECISION_DENY",
  DECISION_HOLD: "DECISION_HOLD",
  AUTHORIZATION_REQUIRED: "AUTHORIZATION_REQUIRED",
  AUTHORIZATION_INVALID: "AUTHORIZATION_INVALID",
  ACTION_HASH_REQUIRED: "ACTION_HASH_REQUIRED",
  ACTION_HASH_MISMATCH: "ACTION_HASH_MISMATCH",
  CONTEXT_PROVIDER_REQUIRED: "CONTEXT_PROVIDER_REQUIRED",
  CONTEXT_UNAVAILABLE: "CONTEXT_UNAVAILABLE",
  CONTEXT_INVALID: "CONTEXT_INVALID",
  CONTEXT_HOLD_MISMATCH: "CONTEXT_HOLD_MISMATCH",
  CONTEXT_STATE_NOT_EXECUTABLE: "CONTEXT_STATE_NOT_EXECUTABLE",
  CONTEXT_STATE_VERSION_MISMATCH: "CONTEXT_STATE_VERSION_MISMATCH",
  CONTEXT_ACTION_HASH_MISMATCH: "CONTEXT_ACTION_HASH_MISMATCH",
  CONTEXT_POLICY_MISMATCH: "CONTEXT_POLICY_MISMATCH",
  CONTEXT_CHANGED_BEFORE_EXECUTION: "CONTEXT_CHANGED_BEFORE_EXECUTION",
  CLOCK_UNAVAILABLE: "CLOCK_UNAVAILABLE",
  CLOCK_INVALID: "CLOCK_INVALID",
  CLOCK_ROLLBACK: "CLOCK_ROLLBACK",
  AUTHORIZATION_EXPIRY_INVALID: "AUTHORIZATION_EXPIRY_INVALID",
  AUTHORIZATION_EXPIRED_AT_BOUNDARY: "AUTHORIZATION_EXPIRED_AT_BOUNDARY",
  AUTHORIZATION_REPLAYED: "AUTHORIZATION_REPLAYED",
  EXECUTION_IN_PROGRESS: "EXECUTION_IN_PROGRESS",
  EXECUTION_STORE_UNREADABLE: "EXECUTION_STORE_UNREADABLE",
  EXECUTION_STORE_INVALID: "EXECUTION_STORE_INVALID",
  EXECUTION_STORE_WRITE_FAILED: "EXECUTION_STORE_WRITE_FAILED",
  EXECUTOR_TIMEOUT: "EXECUTOR_TIMEOUT",
  EXECUTOR_THREW: "EXECUTOR_THREW",
  EXECUTOR_RESULT_INVALID: "EXECUTOR_RESULT_INVALID",
  ENFORCEMENT_RECEIPT_MISSING: "ENFORCEMENT_RECEIPT_MISSING",
  ENFORCEMENT_RECEIPT_INVALID: "ENFORCEMENT_RECEIPT_INVALID",
  ENFORCEMENT_RECEIPT_UNVERIFIED: "ENFORCEMENT_RECEIPT_UNVERIFIED",
  RECONCILIATION_EVIDENCE_UNVERIFIED: "RECONCILIATION_EVIDENCE_UNVERIFIED",
  RECONCILIATION_REQUIRED: "RECONCILIATION_REQUIRED",
});

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const CONFLICT_REFUSAL_CODES = Object.freeze([
  "DISAGREEMENT_RECORDED",
  "HOLD_BLOCKED",
  "QUORUM_NOT_MET",
  "ESCALATION_REQUIRED",
  "ESCALATION_PENDING",
  "ESCALATION_WINDOW_EXPIRED",
  "ROLE_INDEPENDENCE_VIOLATION",
  "ESCALATION_QUORUM_NOT_SATISFIED",
]);
const CONTEXT_FIELDS = Object.freeze([
  "holdId",
  "state",
  "stateVersion",
  "expiresAt",
  "policySnapshotDigest",
  "actionHash",
]);

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function isObj(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function refused(status, code, extra = {}) {
  return {
    ok: false,
    status,
    executed: false,
    executorInvoked: false,
    executorCalls: 0,
    reconciliationRequired: false,
    code,
    ...extra,
  };
}

function normalizeContext(raw) {
  if (!isObj(raw)) return null;
  const ctx = {};
  for (const key of CONTEXT_FIELDS) ctx[key] = raw[key] ?? null;
  return ctx;
}

function contextsEqual(left, right) {
  if (left === null && right === null) return true;
  if (left === null || right === null) return false;
  return canonicalJson(left) === canonicalJson(right);
}

function loadExecutionStore(storePath) {
  if (!storePath) return new Map();
  if (!fs.existsSync(storePath)) return new Map();
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(storePath, "utf8"));
  } catch {
    const err = new Error("execution store is unreadable");
    err.code = EXECUTION_CODE.EXECUTION_STORE_UNREADABLE;
    throw err;
  }
  if (!isObj(parsed) || parsed.version !== EXECUTION_STORE_VERSION || !isObj(parsed.records)) {
    const err = new Error("execution store is invalid");
    err.code = EXECUTION_CODE.EXECUTION_STORE_INVALID;
    throw err;
  }
  const records = new Map();
  for (const [digest, record] of Object.entries(parsed.records)) {
    if (!SHA256_RE.test(digest) || !isObj(record) || record.authorizationDigest !== digest) {
      const err = new Error("execution store is invalid");
      err.code = EXECUTION_CODE.EXECUTION_STORE_INVALID;
      throw err;
    }
    records.set(digest, record);
  }
  return records;
}

// Cross-process replay claims. Each authorizationDigest owns one claim file
// created with O_CREAT|O_EXCL (open flag "wx"), which the OS makes atomic
// between processes on a shared local filesystem. The JSON store keeps the
// execution records; the claim file is the cross-process reservation.
function claimPathFor(storePath, digest) {
  return path.join(`${storePath}.claims`, `${digest.replace(/^sha256:/, "")}.claim`);
}

function hasClaim(storePath, digest) {
  if (!storePath) return false;
  return fs.existsSync(claimPathFor(storePath, digest));
}

function acquireClaim(storePath, digest, info) {
  if (!storePath) return true;
  const claimPath = claimPathFor(storePath, digest);
  try {
    fs.mkdirSync(path.dirname(claimPath), { recursive: true });
    const fd = fs.openSync(claimPath, "wx", 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(info) + "\n", "utf8");
    } finally {
      fs.closeSync(fd);
    }
    return true;
  } catch (err) {
    if (err && err.code === "EEXIST") return false;
    throw err;
  }
}

function releaseClaim(storePath, digest) {
  if (!storePath) return;
  try { fs.unlinkSync(claimPathFor(storePath, digest)); } catch { /* best effort */ }
}

function persistExecutionStore(storePath, records) {
  if (!storePath) return;
  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true });
  const payload = JSON.stringify({
    version: EXECUTION_STORE_VERSION,
    records: Object.fromEntries(records.entries()),
  }, null, 2) + "\n";
  const temp = `${storePath}.${process.pid}.${Date.now()}.tmp`;
  let fd = null;
  try {
    fd = fs.openSync(temp, "w", 0o600);
    fs.writeFileSync(fd, payload, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(temp, storePath);
  } catch (err) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* best effort */ }
    }
    try { fs.unlinkSync(temp); } catch { /* best effort */ }
    throw err;
  }
}

function normalizeNowOption(now) {
  if (typeof now === "function") return now;
  if (now instanceof Date || typeof now === "string" || typeof now === "number") return () => now;
  return () => new Date().toISOString();
}

function resolveDeadline(candidates) {
  const instants = [];
  for (const raw of candidates) {
    if (raw === null || raw === undefined) continue;
    const parsed = parseInstantValue(raw);
    if (!parsed.ok) return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_EXPIRY_INVALID };
    instants.push(parsed.ms);
  }
  return { ok: true, ms: instants.length > 0 ? Math.min(...instants) : null };
}

function validateDirectRelease(authorization) {
  const release = authorization.release;
  if (!isObj(release)) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (release.ok !== true || release.state !== "RELEASED" || release.decision !== "ALLOW") {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (typeof release.holdId !== "string" || release.holdId.length === 0) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (typeof release.recordDigest !== "string" || !SHA256_RE.test(release.recordDigest)) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (isObj(release.decisionRecord) && release.decisionRecord.recordDigest !== release.recordDigest) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  return {
    ok: true,
    kind: "DIRECT_RELEASE",
    digest: release.recordDigest,
    holdId: release.holdId,
    stateVersion: Number.isInteger(release.stateVersion) ? release.stateVersion : null,
    actionHash: authorization.actionHash ?? null,
    expiresAt: authorization.expiresAt ?? null,
    allowedStates: ["RELEASED"],
  };
}

function validateEscalationQuorum(authorization) {
  const evaluation = authorization.evaluation;
  const policySnapshot = authorization.policySnapshot;
  if (!isObj(evaluation) || !isObj(policySnapshot)) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (evaluation.releaseAuthorized !== true || evaluation.decision !== "ALLOW" || evaluation.state !== "RELEASE_AUTHORIZED") {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (typeof evaluation.code !== "string" || CONFLICT_REFUSAL_CODES.includes(evaluation.code)) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  let verified;
  try {
    verified = verifyPolicySnapshot(policySnapshot);
  } catch {
    verified = { ok: false };
  }
  if (!verified || verified.ok !== true) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (authorization.policySnapshotDigest !== undefined && authorization.policySnapshotDigest !== policySnapshot.snapshotDigest) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  const events = Array.isArray(evaluation.events) ? evaluation.events : [];
  const hasQuorumEvent = events.some((ev) => isObj(ev)
    && (ev.type === "QUORUM_SATISFIED" || ev.type === "ESCALATION_QUORUM_SATISFIED")
    && ev.holdId === policySnapshot.holdId
    && ev.actionHash === policySnapshot.actionHash
    && ev.policySnapshotDigest === policySnapshot.snapshotDigest);
  if (!hasQuorumEvent) {
    return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  if (evaluation.code === "ESCALATION_RELEASE_OVER_OBJECTION") {
    const overObjection = events.some((ev) => isObj(ev)
      && ev.type === "RELEASE_OVER_OBJECTION"
      && ev.holdId === policySnapshot.holdId
      && ev.actionHash === policySnapshot.actionHash
      && ev.policySnapshotDigest === policySnapshot.snapshotDigest);
    if (!overObjection) return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  }
  const releaseDigests = (Array.isArray(evaluation.evidence?.releases) ? evaluation.evidence.releases : [])
    .map((d) => d?.decisionDigest).filter((d) => typeof d === "string").sort();
  const escalationDigests = (Array.isArray(evaluation.evidence?.escalations) ? evaluation.evidence.escalations : [])
    .map((d) => d?.decisionDigest).filter((d) => typeof d === "string").sort();
  const digest = `sha256:${sha256Hex(canonicalJson({
    kind: "ESCALATION_QUORUM",
    holdId: policySnapshot.holdId,
    actionHash: policySnapshot.actionHash,
    policySnapshotDigest: policySnapshot.snapshotDigest,
    code: evaluation.code,
    releaseDigests,
    escalationDigests,
  }))}`;
  return {
    ok: true,
    kind: "ESCALATION_QUORUM",
    digest,
    holdId: policySnapshot.holdId,
    stateVersion: null,
    actionHash: policySnapshot.actionHash,
    policySnapshotDigest: policySnapshot.snapshotDigest,
    expiresAt: [
      policySnapshot.policy?.expiresAt,
      policySnapshot.policy?.escalationQuorum?.expiresAt,
      authorization.expiresAt,
    ].filter((v) => v !== null && v !== undefined),
    allowedStates: ["ACTIVE", "ESCALATED"],
  };
}

function validateGateAllow(decision) {
  const digest = `sha256:${sha256Hex(canonicalJson({
    kind: "GATE_ALLOW",
    verdict: decision.verdict,
    intentDigest: decision.intentDigest ?? null,
    policyDigest: decision.policyDigest ?? null,
  }))}`;
  return {
    ok: true,
    kind: "GATE_ALLOW",
    digest,
    holdId: decision.intent?.holdId ?? null,
    stateVersion: null,
    actionHash: null,
    expiresAt: null,
    allowedStates: null,
  };
}

function validateAuthorization(authorization) {
  if (!isObj(authorization)) return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
  if (authorization.kind === "DIRECT_RELEASE") return validateDirectRelease(authorization);
  if (authorization.kind === "ESCALATION_QUORUM") return validateEscalationQuorum(authorization);
  if (authorization.kind === "GATE_ALLOW") {
    if (!isObj(authorization.decision) || authorization.decision.verdict !== "ALLOW") {
      return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
    }
    const gate = validateGateAllow(authorization.decision);
    gate.actionHash = authorization.actionHash ?? null;
    gate.expiresAt = authorization.expiresAt ?? null;
    return gate;
  }
  return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
}

function checkContext(context, auth, expectedActionHash) {
  if (context === null) return { ok: true };
  if (auth.holdId !== null) {
    if (context.holdId !== auth.holdId) return { ok: false, code: EXECUTION_CODE.CONTEXT_HOLD_MISMATCH };
  }
  if (auth.allowedStates !== null) {
    if (!auth.allowedStates.includes(context.state)) {
      return { ok: false, code: EXECUTION_CODE.CONTEXT_STATE_NOT_EXECUTABLE };
    }
  }
  if (auth.stateVersion !== null && context.stateVersion !== null && context.stateVersion !== auth.stateVersion) {
    return { ok: false, code: EXECUTION_CODE.CONTEXT_STATE_VERSION_MISMATCH };
  }
  if (auth.policySnapshotDigest && context.policySnapshotDigest !== null
    && context.policySnapshotDigest !== auth.policySnapshotDigest) {
    return { ok: false, code: EXECUTION_CODE.CONTEXT_POLICY_MISMATCH };
  }
  if (context.actionHash !== null && context.actionHash !== expectedActionHash) {
    return { ok: false, code: EXECUTION_CODE.CONTEXT_ACTION_HASH_MISMATCH };
  }
  return { ok: true };
}

function unsignedBody(value) {
  const body = {};
  for (const key of Object.keys(value)) {
    if (key !== "signature") body[key] = value[key];
  }
  return body;
}

// Signing payloads for external signers. The signature is Ed25519 over these
// exact bytes (canonical JSON with a domain separator); trust roots are the
// verifier-supplied key maps, never keys carried inside the receipt/evidence.
export function enforcementReceiptSigningPayload(receipt) {
  if (!isObj(receipt)) throw new TypeError("receipt must be an object");
  return Buffer.from(canonicalJson({ domain: ENFORCEMENT_RECEIPT_DOMAIN, body: unsignedBody(receipt) }), "utf8");
}

export function reconciliationEvidenceSigningPayload(evidence) {
  if (!isObj(evidence)) throw new TypeError("evidence must be an object");
  return Buffer.from(canonicalJson({ domain: RECONCILIATION_EVIDENCE_DOMAIN, body: unsignedBody(evidence) }), "utf8");
}

function resolveTrustedKey(trustedKeys, keyId) {
  if (!isObj(trustedKeys) || typeof keyId !== "string" || keyId.length === 0) return null;
  if (!Object.prototype.hasOwnProperty.call(trustedKeys, keyId)) return null;
  const entry = trustedKeys[keyId];
  let pem = entry;
  if (isObj(entry)) {
    if (entry.status !== undefined && entry.status !== "ACTIVE") return null;
    pem = entry.publicKeyPem;
  }
  if (typeof pem !== "string" || pem.length === 0) return null;
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === "ed25519" ? key : null;
  } catch {
    return null;
  }
}

function verifySignedBody({ domain, body, signature, trustedKeys }) {
  if (!isObj(signature)
    || signature.alg !== "Ed25519"
    || typeof signature.keyId !== "string"
    || typeof signature.value !== "string"
    || !/^[0-9a-fA-F]{128}$/.test(signature.value)) {
    return false;
  }
  const key = resolveTrustedKey(trustedKeys, signature.keyId);
  if (!key) return false;
  try {
    const bytes = Buffer.from(canonicalJson({ domain, body }), "utf8");
    return edVerify(null, bytes, key, Buffer.from(signature.value, "hex"));
  } catch {
    return false;
  }
}

function validEnforcementReceipt(result, authorizationDigest, expectedActionHash, trustedEnforcementKeys) {
  if (!isObj(result)) return { ok: false, code: EXECUTION_CODE.EXECUTOR_RESULT_INVALID };
  const receipt = result.enforcementReceipt;
  if (receipt === null || receipt === undefined) {
    return { ok: false, code: EXECUTION_CODE.ENFORCEMENT_RECEIPT_MISSING };
  }
  if (!isObj(receipt)
    || receipt.status !== "ENFORCED"
    || receipt.authorizationDigest !== authorizationDigest
    || receipt.actionHash !== expectedActionHash
    || typeof receipt.receiptId !== "string"
    || receipt.receiptId.length === 0) {
    return { ok: false, code: EXECUTION_CODE.ENFORCEMENT_RECEIPT_INVALID };
  }
  const verified = verifySignedBody({
    domain: ENFORCEMENT_RECEIPT_DOMAIN,
    body: unsignedBody(receipt),
    signature: receipt.signature,
    trustedKeys: trustedEnforcementKeys,
  });
  if (!verified) return { ok: false, code: EXECUTION_CODE.ENFORCEMENT_RECEIPT_UNVERIFIED };
  return { ok: true, receipt };
}

function normalizeTimeoutMs(value, fallback) {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback;
}

export function createExecutionBoundary({
  executor,
  now = () => new Date().toISOString(),
  timeoutMs = 5000,
  storePath = null,
  trustedEnforcementKeys = null,
  trustedReconciliationKeys = null,
} = {}) {
  if (typeof executor !== "function") throw new TypeError("execution boundary requires an executor function");
  const clock = normalizeNowOption(now);
  const defaultTimeoutMs = normalizeTimeoutMs(timeoutMs, 5000);
  const records = loadExecutionStore(storePath);

  function save(record) {
    records.set(record.authorizationDigest, record);
    persistExecutionStore(storePath, records);
  }

  async function execute({
    decision = null,
    authorization = null,
    action = undefined,
    contextProvider = null,
    expectedActionHash = null,
    timeoutMs: callTimeoutMs = null,
  } = {}) {
    // A gate DENY always wins. A gate HOLD can only be bypassed by presenting
    // a release/escalation authorization from the lifecycle.
    if (isObj(decision) && decision.verdict === "DENY") {
      return refused(EXECUTION_STATUS.DENIED, EXECUTION_CODE.DECISION_DENY);
    }
    if (!authorization && isObj(decision) && decision.verdict !== "ALLOW") {
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.DECISION_HOLD);
    }

    let auth;
    if (authorization) {
      auth = validateAuthorization(authorization);
    } else if (isObj(decision) && decision.verdict === "ALLOW") {
      auth = validateGateAllow(decision);
      auth.actionHash = expectedActionHash;
    } else {
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.AUTHORIZATION_REQUIRED);
    }
    if (!auth.ok) return refused(EXECUTION_STATUS.HELD, auth.code);

    const actualActionHash = actionHash(action === undefined ? null : action);
    const boundActionHash = auth.actionHash ?? expectedActionHash;
    if (typeof boundActionHash !== "string" || !SHA256_RE.test(boundActionHash)) {
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.ACTION_HASH_REQUIRED);
    }
    if (boundActionHash !== actualActionHash) {
      return refused(EXECUTION_STATUS.DENIED, EXECUTION_CODE.ACTION_HASH_MISMATCH, {
        expectedActionHash: boundActionHash,
        actualActionHash,
      });
    }

    const needsContext = auth.kind !== "GATE_ALLOW";
    if (typeof contextProvider !== "function") {
      if (needsContext) return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.CONTEXT_PROVIDER_REQUIRED);
    }

    function readContext() {
      let raw;
      try {
        raw = contextProvider();
      } catch {
        return { ok: false, code: EXECUTION_CODE.CONTEXT_UNAVAILABLE };
      }
      const context = normalizeContext(raw);
      if (context === null) return { ok: false, code: EXECUTION_CODE.CONTEXT_INVALID };
      return { ok: true, context };
    }

    let preContext = null;
    if (typeof contextProvider === "function") {
      const pre = readContext();
      if (!pre.ok) return refused(EXECUTION_STATUS.HELD, pre.code);
      preContext = pre.context;
      const preCheck = checkContext(preContext, auth, actualActionHash);
      if (!preCheck.ok) return refused(EXECUTION_STATUS.HELD, preCheck.code);
    }

    const preClock = captureTemporalReading({ clock });
    if (!preClock.ok) return refused(EXECUTION_STATUS.HELD, preClock.code);
    const preDeadline = resolveDeadline([
      ...(Array.isArray(auth.expiresAt) ? auth.expiresAt : [auth.expiresAt]),
      preContext?.expiresAt ?? null,
    ]);
    if (!preDeadline.ok) return refused(EXECUTION_STATUS.HELD, preDeadline.code);
    if (preDeadline.ms !== null && preClock.ms >= preDeadline.ms) {
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.AUTHORIZATION_EXPIRED_AT_BOUNDARY, {
        evaluationTime: preClock.iso,
        authorizationExpiresAt: new Date(preDeadline.ms).toISOString(),
      });
    }

    const prior = records.get(auth.digest);
    if (prior || hasClaim(storePath, auth.digest)) {
      let priorStatus = prior ? prior.status : null;
      if (!priorStatus && storePath) {
        try {
          const fresh = loadExecutionStore(storePath).get(auth.digest);
          priorStatus = fresh ? fresh.status : "IN_PROGRESS";
        } catch {
          priorStatus = "IN_PROGRESS";
        }
      }
      priorStatus = priorStatus || "IN_PROGRESS";
      const code = priorStatus === "IN_PROGRESS"
        ? EXECUTION_CODE.EXECUTION_IN_PROGRESS
        : EXECUTION_CODE.AUTHORIZATION_REPLAYED;
      return refused(EXECUTION_STATUS.HELD, code, {
        priorStatus,
        reconciliationRequired: priorStatus === "UNKNOWN" || priorStatus === "IN_PROGRESS",
      });
    }
    if (storePath) {
      let claimed = false;
      try {
        claimed = acquireClaim(storePath, auth.digest, {
          authorizationDigest: auth.digest,
          pid: process.pid,
          acquiredAt: preClock.iso,
        });
      } catch {
        return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED);
      }
      if (!claimed) {
        let priorStatus = "IN_PROGRESS";
        try {
          const fresh = loadExecutionStore(storePath).get(auth.digest);
          if (fresh) priorStatus = fresh.status;
        } catch { /* keep IN_PROGRESS */ }
        const code = priorStatus === "IN_PROGRESS"
          ? EXECUTION_CODE.EXECUTION_IN_PROGRESS
          : EXECUTION_CODE.AUTHORIZATION_REPLAYED;
        return refused(EXECUTION_STATUS.HELD, code, {
          priorStatus,
          reconciliationRequired: priorStatus === "UNKNOWN" || priorStatus === "IN_PROGRESS",
        });
      }
    }

    const startedAt = preClock.iso;
    const record = {
      authorizationDigest: auth.digest,
      kind: auth.kind,
      holdId: auth.holdId,
      actionHash: actualActionHash,
      status: "IN_PROGRESS",
      startedAt,
      finishedAt: null,
      executorCalls: 0,
      reconciliationRequired: false,
      reason: null,
      enforcementReceipt: null,
    };
    try {
      save(record);
    } catch {
      records.delete(auth.digest);
      releaseClaim(storePath, auth.digest);
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED);
    }

    function releaseReservation() {
      records.delete(auth.digest);
      try { persistExecutionStore(storePath, records); } catch { /* the caller still fails closed */ }
      releaseClaim(storePath, auth.digest);
    }

    // Final boundary check immediately before execution. This is where a
    // context mutation, state-version change, clock rollback, or expiry
    // crossing that happened after authorization is caught.
    let finalContext = null;
    if (typeof contextProvider === "function") {
      const finalRead = readContext();
      if (!finalRead.ok) {
        releaseReservation();
        return refused(EXECUTION_STATUS.HELD, finalRead.code);
      }
      finalContext = finalRead.context;
      if (!contextsEqual(preContext, finalContext)) {
        releaseReservation();
        return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.CONTEXT_CHANGED_BEFORE_EXECUTION);
      }
      const finalCheck = checkContext(finalContext, auth, actualActionHash);
      if (!finalCheck.ok) {
        releaseReservation();
        return refused(EXECUTION_STATUS.HELD, finalCheck.code);
      }
    }
    const finalClock = captureTemporalReading({ clock, previousMs: preClock.ms });
    if (!finalClock.ok) {
      releaseReservation();
      return refused(EXECUTION_STATUS.HELD, finalClock.code);
    }
    const finalDeadline = resolveDeadline([
      ...(Array.isArray(auth.expiresAt) ? auth.expiresAt : [auth.expiresAt]),
      finalContext?.expiresAt ?? null,
    ]);
    if (!finalDeadline.ok) {
      releaseReservation();
      return refused(EXECUTION_STATUS.HELD, finalDeadline.code);
    }
    if (finalDeadline.ms !== null && finalClock.ms >= finalDeadline.ms) {
      releaseReservation();
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.AUTHORIZATION_EXPIRED_AT_BOUNDARY, {
        evaluationTime: finalClock.iso,
        authorizationExpiresAt: new Date(finalDeadline.ms).toISOString(),
      });
    }

    record.executorCalls = 1;
    record.finishedAt = null;
    try {
      save(record);
    } catch {
      releaseReservation();
      return refused(EXECUTION_STATUS.HELD, EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED);
    }

    const effectiveTimeout = normalizeTimeoutMs(callTimeoutMs, defaultTimeoutMs);
    const payload = {
      action: clone(action),
      actionHash: actualActionHash,
      authorizationDigest: auth.digest,
      holdId: auth.holdId,
      kind: auth.kind,
      idempotencyKey: auth.digest,
    };

    let timer = null;
    let rawResult;
    let timedOut = false;
    try {
      const execution = Promise.resolve().then(() => executor(payload));
      const timeout = new Promise((resolve) => {
        timer = setTimeout(() => { timedOut = true; resolve({ __timeout: true }); }, effectiveTimeout);
      });
      rawResult = await Promise.race([execution, timeout]);
    } catch {
      rawResult = { __threw: true };
    } finally {
      if (timer !== null) clearTimeout(timer);
    }

    let outcome;
    if (rawResult && rawResult.__timeout) {
      outcome = { status: "UNKNOWN", code: EXECUTION_CODE.EXECUTOR_TIMEOUT };
    } else if (rawResult && rawResult.__threw) {
      outcome = { status: "UNKNOWN", code: EXECUTION_CODE.EXECUTOR_THREW };
    } else {
      const checked = validEnforcementReceipt(rawResult, auth.digest, actualActionHash, trustedEnforcementKeys);
      if (checked.ok) {
        outcome = { status: "ENFORCED", code: EXECUTION_CODE.ENFORCED, receipt: checked.receipt };
      } else {
        outcome = { status: "UNKNOWN", code: checked.code };
      }
    }

    const finishedReading = captureTemporalReading({ clock });
    const finishedAt = finishedReading.ok ? finishedReading.iso : null;
    const updated = {
      ...record,
      status: outcome.status === "ENFORCED" ? "ENFORCED" : "UNKNOWN",
      finishedAt,
      reconciliationRequired: outcome.status !== "ENFORCED",
      reason: outcome.code,
      enforcementReceipt: outcome.status === "ENFORCED" ? outcome.receipt : null,
    };
    records.set(auth.digest, updated);
    try {
      persistExecutionStore(storePath, records);
    } catch {
      updated.status = "UNKNOWN";
      updated.reconciliationRequired = true;
      updated.reason = EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED;
      records.set(auth.digest, updated);
      return {
        ok: false,
        status: EXECUTION_STATUS.UNKNOWN,
        executed: false,
        executorInvoked: true,
        executorCalls: 1,
        reconciliationRequired: true,
        code: EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED,
        authorizationDigest: auth.digest,
        actionHash: actualActionHash,
      };
    }

    if (updated.status === "ENFORCED") {
      return {
        ok: true,
        status: EXECUTION_STATUS.EXECUTED,
        executed: true,
        executorInvoked: true,
        executorCalls: 1,
        reconciliationRequired: false,
        code: EXECUTION_CODE.ENFORCED,
        authorizationDigest: auth.digest,
        actionHash: actualActionHash,
        enforcementReceipt: outcome.receipt,
      };
    }
    return {
      ok: false,
      status: EXECUTION_STATUS.UNKNOWN,
      executed: false,
      executorInvoked: true,
      executorCalls: 1,
      reconciliationRequired: true,
      code: outcome.code,
      authorizationDigest: auth.digest,
      actionHash: actualActionHash,
    };
  }

  function reconcile({ authorizationDigest, evidence } = {}) {
    if (typeof authorizationDigest !== "string" || !SHA256_RE.test(authorizationDigest)) {
      return { ok: false, code: EXECUTION_CODE.AUTHORIZATION_INVALID };
    }
    const record = records.get(authorizationDigest);
    if (!record) return { ok: false, code: "EXECUTION_RECORD_NOT_FOUND" };
    if (record.status === "ENFORCED") {
      return { ok: true, status: "ENFORCED", alreadyReconciled: true, record: clone(record) };
    }
    if (record.status !== "UNKNOWN" && record.status !== "IN_PROGRESS") {
      return { ok: false, code: "EXECUTION_NOT_IN_DOUBT", status: record.status };
    }
    if (!isObj(evidence)
      || evidence.authorizationDigest !== authorizationDigest
      || (evidence.status !== "APPLIED" && evidence.status !== "NOT_APPLIED")
      || typeof evidence.source !== "string"
      || evidence.source.length === 0) {
      return { ok: false, code: "RECONCILIATION_EVIDENCE_INVALID", record: clone(record) };
    }
    const verified = verifySignedBody({
      domain: RECONCILIATION_EVIDENCE_DOMAIN,
      body: unsignedBody(evidence),
      signature: evidence.signature,
      trustedKeys: trustedReconciliationKeys,
    });
    if (!verified) {
      return { ok: false, code: EXECUTION_CODE.RECONCILIATION_EVIDENCE_UNVERIFIED, record: clone(record) };
    }
    const reading = captureTemporalReading({ clock });
    const updated = {
      ...record,
      status: evidence.status === "APPLIED" ? "ENFORCED" : "NOT_APPLIED",
      reconciliationRequired: false,
      reconciled: true,
      reconciledAt: reading.ok ? reading.iso : null,
      reconciliationSource: evidence.source,
      reconciliationEvidenceDigest: `sha256:${sha256Hex(canonicalJson(evidence))}`,
    };
    try {
      save(updated);
    } catch {
      return { ok: false, code: EXECUTION_CODE.EXECUTION_STORE_WRITE_FAILED, record: clone(record) };
    }
    return { ok: true, status: updated.status, reconciled: true, record: clone(updated) };
  }

  function getExecutionRecord(authorizationDigest) {
    return clone(records.get(authorizationDigest));
  }

  function listExecutionRecords() {
    return [...records.values()].map(clone);
  }

  return Object.freeze({
    version: EXECUTION_BOUNDARY_VERSION,
    execute,
    reconcile,
    getExecutionRecord,
    listExecutionRecords,
  });
}
