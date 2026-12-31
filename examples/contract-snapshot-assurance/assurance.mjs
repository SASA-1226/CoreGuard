// CG-CS/1 — Contract Snapshot payment-to-fulfillment assurance reference.
//
// Synthetic/offline reference implementation. It keeps six evidence classes
// separate: payment confirmation, authenticity, source authority, settlement
// confirmation, fulfillment authorization, and execution evidence. A payment
// confirmation never becomes settlement evidence, a valid signature never
// becomes authorization, and a submitted execution request never becomes
// success. Any outcome that cannot be established stays UNKNOWN until an
// authorized reconciliation artifact resolves it.
//
// The replay/single-use gate and durable record store use the local filesystem.
// That is a same-host boundary, not distributed consensus or production HA.

import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ASSURANCE_VERSION = "CG-CS/1";
export const STORE_VERSION = "CG-CS-STORE/1";
export const EVIDENCE_DOMAIN = "CG-CS/1:ENVELOPE";
export const RECEIPT_DOMAIN = "CG-CS/1:RECEIPT";

export const EVIDENCE_KIND = Object.freeze({
  PAYMENT_CONFIRMATION: "PAYMENT_CONFIRMATION",
  SETTLEMENT_CONFIRMATION: "SETTLEMENT_CONFIRMATION",
  FULFILLMENT_AUTHORIZATION: "FULFILLMENT_AUTHORIZATION",
  EXECUTION_RECEIPT: "EXECUTION_RECEIPT",
  RECONCILIATION_EVIDENCE: "RECONCILIATION_EVIDENCE",
});

export const ROLE = Object.freeze({
  PAYMENT_PROVIDER: "PAYMENT_PROVIDER",
  SETTLEMENT_SOURCE: "SETTLEMENT_SOURCE",
  FULFILLMENT_AUTHORITY: "FULFILLMENT_AUTHORITY",
  EXECUTOR: "EXECUTOR",
  RECONCILIATION_SOURCE: "RECONCILIATION_SOURCE",
  RECEIPT_SIGNER: "RECEIPT_SIGNER",
});

export const ROLE_FOR_KIND = Object.freeze({
  [EVIDENCE_KIND.PAYMENT_CONFIRMATION]: ROLE.PAYMENT_PROVIDER,
  [EVIDENCE_KIND.SETTLEMENT_CONFIRMATION]: ROLE.SETTLEMENT_SOURCE,
  [EVIDENCE_KIND.FULFILLMENT_AUTHORIZATION]: ROLE.FULFILLMENT_AUTHORITY,
  [EVIDENCE_KIND.EXECUTION_RECEIPT]: ROLE.EXECUTOR,
  [EVIDENCE_KIND.RECONCILIATION_EVIDENCE]: ROLE.RECONCILIATION_SOURCE,
});

export const STATUS = Object.freeze({
  ALLOW: "ALLOW",
  DENY: "DENY",
  HOLD: "HOLD",
  UNKNOWN: "UNKNOWN",
  RECONCILED_FULFILLED: "RECONCILED_FULFILLED",
  RECONCILED_NOT_FULFILLED: "RECONCILED_NOT_FULFILLED",
});

export const CODE = Object.freeze({
  EXECUTED_RECEIPT_VERIFIED: "EXECUTED_RECEIPT_VERIFIED",
  HOLD_INPUT_INVALID: "HOLD_INPUT_INVALID",
  HOLD_EVIDENCE_MALFORMED: "HOLD_EVIDENCE_MALFORMED",
  HOLD_EVIDENCE_UNAUTHENTIC: "HOLD_EVIDENCE_UNAUTHENTIC",
  HOLD_EVIDENCE_AUTHORITY: "HOLD_EVIDENCE_AUTHORITY",
  HOLD_EVIDENCE_STALE_OR_FUTURE: "HOLD_EVIDENCE_STALE_OR_FUTURE",
  HOLD_EVIDENCE_BINDING_MISMATCH: "HOLD_EVIDENCE_BINDING_MISMATCH",
  HOLD_PAYMENT_EVIDENCE_MISSING: "HOLD_PAYMENT_EVIDENCE_MISSING",
  HOLD_PAYMENT_NOT_CONFIRMED: "HOLD_PAYMENT_NOT_CONFIRMED",
  HOLD_SETTLEMENT_EVIDENCE_MISSING: "HOLD_SETTLEMENT_EVIDENCE_MISSING",
  HOLD_SETTLEMENT_NOT_CONFIRMED: "HOLD_SETTLEMENT_NOT_CONFIRMED",
  HOLD_SETTLEMENT_NOT_INDEPENDENT: "HOLD_SETTLEMENT_NOT_INDEPENDENT",
  HOLD_EVIDENCE_CONFLICT: "HOLD_EVIDENCE_CONFLICT",
  HOLD_AUTHORIZATION_INVALID: "HOLD_AUTHORIZATION_INVALID",
  HOLD_AUTHORIZATION_MISSING: "HOLD_AUTHORIZATION_MISSING",
  DENY_AUTHORIZATION_MISMATCH: "DENY_AUTHORIZATION_MISMATCH",
  DENY_AUTHORIZATION_EXPIRED: "DENY_AUTHORIZATION_EXPIRED",
  DENY_AUTHORIZATION_NOT_YET_VALID: "DENY_AUTHORIZATION_NOT_YET_VALID",
  DENY_AUTHORIZATION_REVOKED: "DENY_AUTHORIZATION_REVOKED",
  HOLD_STORE_UNREADABLE: "HOLD_STORE_UNREADABLE",
  HOLD_CONCURRENT_FULFILLMENT: "HOLD_CONCURRENT_FULFILLMENT",
  HOLD_IDEMPOTENCY_CONFLICT: "HOLD_IDEMPOTENCY_CONFLICT",
  DENY_DUPLICATE_FULFILLMENT: "DENY_DUPLICATE_FULFILLMENT",
  DENY_AUTHORIZATION_EXPIRED_AT_BOUNDARY: "DENY_AUTHORIZATION_EXPIRED_AT_BOUNDARY",
  DENY_AUTHORIZATION_REVOKED_AT_BOUNDARY: "DENY_AUTHORIZATION_REVOKED_AT_BOUNDARY",
  HOLD_CONTEXT_CHANGED_BEFORE_EXECUTION: "HOLD_CONTEXT_CHANGED_BEFORE_EXECUTION",
  UNKNOWN_EXECUTOR_TIMEOUT: "UNKNOWN_EXECUTOR_TIMEOUT",
  UNKNOWN_EXECUTOR_ERROR: "UNKNOWN_EXECUTOR_ERROR",
  UNKNOWN_EXECUTION_RECEIPT_MISSING: "UNKNOWN_EXECUTION_RECEIPT_MISSING",
  UNKNOWN_EXECUTION_RECEIPT_INVALID: "UNKNOWN_EXECUTION_RECEIPT_INVALID",
  UNKNOWN_RECONCILIATION_REQUIRED: "UNKNOWN_RECONCILIATION_REQUIRED",
  UNKNOWN_RECONCILIATION_INCONCLUSIVE: "UNKNOWN_RECONCILIATION_INCONCLUSIVE",
  HOLD_RECONCILIATION_EVIDENCE_INVALID: "HOLD_RECONCILIATION_EVIDENCE_INVALID",
  RECONCILIATION_NO_RECORD: "RECONCILIATION_NO_RECORD",
  DENY_RECONCILIATION_NOT_APPLICABLE: "DENY_RECONCILIATION_NOT_APPLICABLE",
  RECONCILIATION_FULFILLED: "RECONCILIATION_FULFILLED",
  RECONCILIATION_NOT_FULFILLED: "RECONCILIATION_NOT_FULFILLED",
});

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const CONTRACT_FIELDS = Object.freeze(["contractId", "reportId", "amountMinor", "currency", "payee"]);
const PAYMENT_FIELDS = Object.freeze([...CONTRACT_FIELDS, "paymentId", "sourceId", "status"]);
const SETTLEMENT_FIELDS = Object.freeze([...CONTRACT_FIELDS, "paymentId", "sourceId", "settlementRef", "status"]);
const AUTH_FIELDS = Object.freeze([...CONTRACT_FIELDS, "authorizationId", "issuedAt", "expiresAt"]);
const EXEC_FIELDS = Object.freeze([...CONTRACT_FIELDS, "operationDigest", "executionId", "status", "completedAt"]);
const RECON_FIELDS = Object.freeze([...CONTRACT_FIELDS, "outcome", "evidenceRef"]);

function isObj(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function digestObject(value) {
  return "sha256:" + sha256Hex(canonicalJson(value));
}

export function generateKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
}

export function createRegistry(keys) {
  if (!Array.isArray(keys)) throw new TypeError("registry keys must be an array");
  return { schema: "coreguard.contract-snapshot.registry/1", keys: clone(keys) };
}

function signBytes(message, privateKeyPem) {
  return edSign(null, Buffer.from(message, "utf8"), privateKeyPem).toString("base64");
}

function verifyBytes(message, signatureB64, publicKeyPem) {
  try {
    return edVerify(null, Buffer.from(message, "utf8"), publicKeyPem, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

function envelopeSigningMessage(kind, keyId, observedAt, payload) {
  return canonicalJson({ domain: EVIDENCE_DOMAIN, version: ASSURANCE_VERSION, kind, keyId, observedAt, payload });
}

export function signEnvelope(kind, payload, { keyId, privateKeyPem, observedAt }) {
  const signature = signBytes(envelopeSigningMessage(kind, keyId, observedAt, payload), privateKeyPem);
  return { kind, keyId, observedAt, payload: clone(payload), signature };
}

function lookupKey(registry, keyId, role, now) {
  if (!isObj(registry) || !Array.isArray(registry.keys)) return { ok: false, code: "REGISTRY_INVALID" };
  const key = registry.keys.find((k) => k && k.keyId === keyId);
  if (!key) return { ok: false, code: "UNKNOWN_KEY" };
  if (key.status !== "ACTIVE") return { ok: false, code: "KEY_NOT_ACTIVE" };
  if (key.role !== role) return { ok: false, code: "ROLE_MISMATCH", expectedRole: role, actualRole: key.role };
  if (typeof key.validFrom === "number" && now < key.validFrom) return { ok: false, code: "KEY_NOT_YET_VALID" };
  if (typeof key.validUntil === "number" && now >= key.validUntil) return { ok: false, code: "KEY_EXPIRED" };
  return { ok: true, key };
}

function checkFields(payload, fields) {
  if (!isObj(payload)) return "payload is not an object";
  for (const field of fields) {
    if (!(field in payload)) return `missing field: ${field}`;
  }
  for (const field of CONTRACT_FIELDS) {
    if (field === "amountMinor") continue;
    if (typeof payload[field] !== "string" || payload[field].length === 0) return `invalid field: ${field}`;
  }
  if ("amountMinor" in payload && !(Number.isSafeInteger(payload.amountMinor) && payload.amountMinor > 0)) {
    return "invalid field: amountMinor";
  }
  return null;
}

export function verifyEvidenceEnvelope(envelope, { registry, now, maxEvidenceAgeSeconds = 300, maxClockSkewSeconds = 60, checkFreshness = true } = {}) {
  const base = { ok: false, code: null, detail: null, kind: null, keyId: null };
  if (!isObj(envelope)) return { ...base, code: "MALFORMED", detail: "envelope is not an object" };
  const kind = envelope.kind;
  if (typeof kind !== "string" || !(kind in ROLE_FOR_KIND)) return { ...base, code: "MALFORMED", detail: "unknown evidence kind" };
  if (typeof envelope.keyId !== "string" || envelope.keyId.length === 0) return { ...base, kind, code: "MALFORMED", detail: "missing keyId" };
  if (!Number.isSafeInteger(envelope.observedAt) || envelope.observedAt <= 0) return { ...base, kind, code: "MALFORMED", detail: "invalid observedAt" };
  if (!isObj(envelope.payload)) return { ...base, kind, code: "MALFORMED", detail: "payload is not an object" };
  if (typeof envelope.signature !== "string" || envelope.signature.length === 0) {
    return { ...base, kind, keyId: envelope.keyId, code: "MALFORMED", detail: "missing signature" };
  }
  const expectedRole = ROLE_FOR_KIND[kind];
  const keyLookup = lookupKey(registry, envelope.keyId, expectedRole, now);
  if (!keyLookup.ok) {
    if (keyLookup.code === "ROLE_MISMATCH") {
      return { ...base, kind, keyId: envelope.keyId, code: "UNAUTHORIZED", detail: `signer role ${keyLookup.actualRole} cannot sign ${kind}` };
    }
    return { ...base, kind, keyId: envelope.keyId, code: "UNAUTHENTIC", detail: keyLookup.code };
  }
  const message = envelopeSigningMessage(kind, envelope.keyId, envelope.observedAt, envelope.payload);
  if (!verifyBytes(message, envelope.signature, keyLookup.key.publicKeyPem)) {
    return { ...base, kind, keyId: envelope.keyId, code: "UNAUTHENTIC", detail: "signature does not verify" };
  }
  if (checkFreshness) {
    if (envelope.observedAt > now + maxClockSkewSeconds) {
      return { ...base, kind, keyId: envelope.keyId, code: "STALE_OR_FUTURE", detail: "evidence observedAt is in the future" };
    }
    if (now - envelope.observedAt > maxEvidenceAgeSeconds) {
      return { ...base, kind, keyId: envelope.keyId, code: "STALE_OR_FUTURE", detail: "evidence is older than maxEvidenceAgeSeconds" };
    }
  }
  return { ok: true, kind, keyId: envelope.keyId, code: "OK", detail: null };
}

function bindingMismatch(payload, contract) {
  for (const field of CONTRACT_FIELDS) {
    if (payload[field] !== contract[field]) return `evidence ${field} does not match the contract`;
  }
  return null;
}

export function assessEvidence(evidence, { contract, registry, now, requiredSettlement = true, maxEvidenceAgeSeconds = 300, maxClockSkewSeconds = 60 } = {}) {
  const reasons = [];
  const classes = {
    paymentConfirmation: "MISSING",
    settlementConfirmation: "MISSING",
    authenticity: "NOT_ESTABLISHED",
    authority: "NOT_ESTABLISHED",
    binding: "NOT_ESTABLISHED",
    independence: "NOT_ESTABLISHED",
    temporal: "NOT_ESTABLISHED",
    conflict: "NONE",
  };
  const add = (code, detail) => {
    if (!reasons.some((r) => r.code === code && r.detail === detail)) reasons.push({ code, detail });
  };
  if (!Array.isArray(evidence) || evidence.length === 0) {
    add(CODE.HOLD_PAYMENT_EVIDENCE_MISSING, "no evidence envelopes supplied");
    add(CODE.HOLD_SETTLEMENT_EVIDENCE_MISSING, "no settlement evidence supplied");
    return { ok: false, code: CODE.HOLD_PAYMENT_EVIDENCE_MISSING, reasons, classes, normalized: { payment: null, settlement: null } };
  }

  const buckets = { payment: [], settlement: [], other: [] };
  for (const envelope of evidence) {
    if (!isObj(envelope) || !(envelope.kind in ROLE_FOR_KIND)) {
      add(CODE.HOLD_EVIDENCE_MALFORMED, "unknown or non-object evidence envelope");
      classes.authenticity = "FAILED";
      continue;
    }
    if (envelope.kind !== EVIDENCE_KIND.PAYMENT_CONFIRMATION && envelope.kind !== EVIDENCE_KIND.SETTLEMENT_CONFIRMATION) {
      add(CODE.HOLD_EVIDENCE_AUTHORITY, `unexpected evidence kind in evidence set: ${envelope.kind}`);
      buckets.other.push(envelope);
      continue;
    }
    const check = verifyEvidenceEnvelope(envelope, { registry, now, maxEvidenceAgeSeconds, maxClockSkewSeconds });
    if (!check.ok) {
      if (check.code === "MALFORMED") add(CODE.HOLD_EVIDENCE_MALFORMED, check.detail || "malformed envelope");
      else if (check.code === "UNAUTHENTIC") add(CODE.HOLD_EVIDENCE_UNAUTHENTIC, check.detail || "invalid signature or key");
      else if (check.code === "UNAUTHORIZED") add(CODE.HOLD_EVIDENCE_AUTHORITY, check.detail || "unauthorized signer role");
      else if (check.code === "STALE_OR_FUTURE") add(CODE.HOLD_EVIDENCE_STALE_OR_FUTURE, check.detail || "stale or future evidence");
      if (["UNAUTHENTIC", "MALFORMED"].includes(check.code)) classes.authenticity = "FAILED";
      else if (check.code === "UNAUTHORIZED") classes.authority = "FAILED";
      else if (check.code === "STALE_OR_FUTURE") classes.temporal = "FAILED";
      continue;
    }
    const isPayment = envelope.kind === EVIDENCE_KIND.PAYMENT_CONFIRMATION;
    const fields = isPayment ? PAYMENT_FIELDS : SETTLEMENT_FIELDS;
    const missing = checkFields(envelope.payload, fields);
    if (missing) {
      add(CODE.HOLD_EVIDENCE_MALFORMED, missing);
      classes.authenticity = classes.authenticity === "FAILED" ? "FAILED" : "NOT_ESTABLISHED";
      continue;
    }
    const mismatch = bindingMismatch(envelope.payload, contract);
    if (mismatch) {
      add(CODE.HOLD_EVIDENCE_BINDING_MISMATCH, mismatch);
      classes.binding = "FAILED";
      continue;
    }
    if (isPayment) {
      if (envelope.payload.status !== "CONFIRMED") add(CODE.HOLD_PAYMENT_NOT_CONFIRMED, `payment status is ${envelope.payload.status}`);
      if (typeof envelope.payload.paymentId !== "string" || typeof envelope.payload.sourceId !== "string") {
        add(CODE.HOLD_EVIDENCE_MALFORMED, "payment evidence needs paymentId and sourceId");
        continue;
      }
      buckets.payment.push(envelope);
    } else {
      if (envelope.payload.status !== "SETTLED") add(CODE.HOLD_SETTLEMENT_NOT_CONFIRMED, `settlement status is ${envelope.payload.status}`);
      if (typeof envelope.payload.paymentId !== "string" || typeof envelope.payload.sourceId !== "string" || typeof envelope.payload.settlementRef !== "string") {
        add(CODE.HOLD_EVIDENCE_MALFORMED, "settlement evidence needs paymentId, sourceId and settlementRef");
        continue;
      }
      buckets.settlement.push(envelope);
    }
  }

  if (buckets.payment.length === 0) {
    add(CODE.HOLD_PAYMENT_EVIDENCE_MISSING, "no valid signed payment confirmation");
    classes.paymentConfirmation = "MISSING";
  } else {
    classes.paymentConfirmation = "COMPLETE";
    classes.authenticity = "VERIFIED";
    classes.authority = "VERIFIED";
    classes.temporal = "VERIFIED";
    classes.binding = "VERIFIED";
  }

  if (buckets.settlement.length === 0) {
    if (requiredSettlement) add(CODE.HOLD_SETTLEMENT_EVIDENCE_MISSING, "payment confirmation is not settlement evidence");
    classes.settlementConfirmation = "MISSING";
  } else {
    classes.settlementConfirmation = "COMPLETE";
    if (classes.authenticity !== "FAILED") classes.authenticity = "VERIFIED";
    if (classes.authority !== "FAILED") classes.authority = "VERIFIED";
    if (classes.temporal !== "FAILED") classes.temporal = "VERIFIED";
    if (classes.binding !== "FAILED") classes.binding = "VERIFIED";
  }

  // Conflicting evidence: two valid envelopes of the same class that assert
  // different payloads (for example two different paymentIds or settlementRefs).
  for (const [bucketName, bucket] of [["payment", buckets.payment], ["settlement", buckets.settlement]]) {
    if (bucket.length > 1) {
      const digests = new Set(bucket.map((e) => digestObject(e.payload)));
      if (digests.size > 1) {
        classes.conflict = "CONFLICTING";
        add(CODE.HOLD_EVIDENCE_CONFLICT, `conflicting ${bucketName} evidence envelopes`);
      }
    }
  }

  const independentSource = (payment, settlement) => {
    if (!payment || !settlement) return false;
    if (settlement.keyId === payment.keyId) return false;
    if (settlement.payload.sourceId === payment.payload.sourceId) return false;
    if (settlement.payload.paymentId !== payment.payload.paymentId) return false;
    return true;
  };
  if (classes.paymentConfirmation === "COMPLETE" && classes.settlementConfirmation === "COMPLETE") {
    const payment = buckets.payment[0];
    const settlement = buckets.settlement[0];
    if (!independentSource(payment, settlement)) {
      classes.independence = "FAILED";
      add(CODE.HOLD_SETTLEMENT_NOT_INDEPENDENT, "settlement source is not independent from payment source or payment reference");
    } else {
      classes.independence = "INDEPENDENT_SOURCE_VERIFIED";
    }
  }

  const priority = [
    CODE.HOLD_EVIDENCE_MALFORMED,
    CODE.HOLD_EVIDENCE_UNAUTHENTIC,
    CODE.HOLD_EVIDENCE_AUTHORITY,
    CODE.HOLD_EVIDENCE_STALE_OR_FUTURE,
    CODE.HOLD_EVIDENCE_BINDING_MISMATCH,
    CODE.HOLD_PAYMENT_EVIDENCE_MISSING,
    CODE.HOLD_PAYMENT_NOT_CONFIRMED,
    CODE.HOLD_SETTLEMENT_EVIDENCE_MISSING,
    CODE.HOLD_SETTLEMENT_NOT_CONFIRMED,
    CODE.HOLD_EVIDENCE_CONFLICT,
    CODE.HOLD_SETTLEMENT_NOT_INDEPENDENT,
  ];
  if (reasons.length === 0) {
    return {
      ok: true,
      code: "EVIDENCE_COMPLETE",
      reasons: [],
      classes,
      normalized: { payment: clone(buckets.payment[0]), settlement: clone(buckets.settlement[0]) },
    };
  }
  const code = priority.find((c) => reasons.some((r) => r.code === c)) || reasons[0].code;
  return { ok: false, code, reasons, classes, normalized: { payment: null, settlement: null } };
}

function normalizeContract(contract) {
  if (!isObj(contract)) return null;
  const out = {};
  for (const field of CONTRACT_FIELDS) {
    if (field === "amountMinor") continue;
    if (typeof contract[field] !== "string" || contract[field].length === 0) return null;
    out[field] = contract[field];
  }
  if (!(Number.isSafeInteger(contract.amountMinor) && contract.amountMinor > 0)) return null;
  out.amountMinor = contract.amountMinor;
  return out;
}

function authorizationBindingMismatch(payload, contract) {
  for (const field of CONTRACT_FIELDS) {
    if (payload[field] !== contract[field]) return `authorization ${field} does not match the contract`;
  }
  return null;
}

export function assessAuthorization(authorization, { contract, registry, now, revocations = [] } = {}) {
  const fail = (status, code, detail) => ({ ok: false, status, code, detail });
  if (!isObj(authorization)) return fail(STATUS.HOLD, CODE.HOLD_AUTHORIZATION_MISSING, "missing fulfillment authorization");
  const check = verifyEvidenceEnvelope(authorization, { registry, now, checkFreshness: false });
  if (!check.ok) {
    if (check.code === "UNAUTHORIZED") return fail(STATUS.HOLD, CODE.HOLD_EVIDENCE_AUTHORITY, check.detail);
    return fail(STATUS.HOLD, CODE.HOLD_AUTHORIZATION_INVALID, check.detail || "authorization envelope is invalid");
  }
  if (authorization.kind !== EVIDENCE_KIND.FULFILLMENT_AUTHORIZATION) {
    return fail(STATUS.HOLD, CODE.HOLD_AUTHORIZATION_INVALID, "envelope is not a fulfillment authorization");
  }
  const missing = checkFields(authorization.payload, AUTH_FIELDS);
  if (missing) return fail(STATUS.HOLD, CODE.HOLD_AUTHORIZATION_INVALID, missing);
  const { payload } = authorization;
  if (!(Number.isSafeInteger(payload.issuedAt) && Number.isSafeInteger(payload.expiresAt)) || payload.expiresAt <= payload.issuedAt) {
    return fail(STATUS.HOLD, CODE.HOLD_AUTHORIZATION_INVALID, "invalid authorization validity window");
  }
  if (payload.issuedAt > now + 60) return fail(STATUS.DENY, CODE.DENY_AUTHORIZATION_NOT_YET_VALID, "authorization issued in the future");
  const mismatch = authorizationBindingMismatch(payload, contract);
  if (mismatch) return fail(STATUS.DENY, CODE.DENY_AUTHORIZATION_MISMATCH, mismatch);
  if (Array.isArray(revocations) && revocations.includes(payload.authorizationId)) {
    return fail(STATUS.DENY, CODE.DENY_AUTHORIZATION_REVOKED, "authorization is revoked");
  }
  if (now >= payload.expiresAt) return fail(STATUS.DENY, CODE.DENY_AUTHORIZATION_EXPIRED, "authorization is expired at evaluation time");
  return { ok: true, code: "AUTHORIZATION_VALID", authorization: clone(authorization) };
}

export function evaluatePreExecution({ input, registry, now, revocations = [] } = {}) {
  const base = {
    executed: false,
    executorCalls: 0,
    reconciliationRequired: false,
    executionReceipt: null,
    evidenceAssessment: null,
    authorizationCheck: null,
  };
  if (!isObj(input)) return { ...base, status: STATUS.HOLD, code: CODE.HOLD_INPUT_INVALID, reasons: [{ code: CODE.HOLD_INPUT_INVALID, detail: "input is not an object" }] };
  const contract = normalizeContract(input.contract);
  if (!contract) return { ...base, status: STATUS.HOLD, code: CODE.HOLD_INPUT_INVALID, reasons: [{ code: CODE.HOLD_INPUT_INVALID, detail: "contract must include contractId, reportId, amountMinor, currency, payee" }] };
  if (typeof input.idempotencyKey !== "string" || input.idempotencyKey.length === 0) {
    return { ...base, status: STATUS.HOLD, code: CODE.HOLD_INPUT_INVALID, reasons: [{ code: CODE.HOLD_INPUT_INVALID, detail: "idempotencyKey is required" }] };
  }
  const policy = isObj(input.policy) ? input.policy : {};
  const requiredSettlement = policy.requiredSettlement !== false;
  const evidence = assessEvidence(input.evidence, {
    contract,
    registry,
    now,
    requiredSettlement,
    maxEvidenceAgeSeconds: Number.isInteger(policy.maxEvidenceAgeSeconds) ? policy.maxEvidenceAgeSeconds : 300,
    maxClockSkewSeconds: Number.isInteger(policy.maxClockSkewSeconds) ? policy.maxClockSkewSeconds : 60,
  });
  base.evidenceAssessment = evidence.classes;
  if (!evidence.ok) {
    return { ...base, status: STATUS.HOLD, code: evidence.code, reasons: evidence.reasons };
  }
  const auth = assessAuthorization(input.authorization, { contract, registry, now, revocations });
  base.authorizationCheck = { ok: auth.ok, code: auth.code, detail: auth.detail || null };
  if (!auth.ok) {
    return { ...base, status: auth.status, code: auth.code, reasons: [{ code: auth.code, detail: auth.detail }] };
  }
  return {
    ...base,
    status: STATUS.ALLOW,
    code: "PRE_EXECUTION_ALLOW",
    reasons: [],
    contract,
    operationDigest: digestObject(contract),
  };
}

// ---------- durable store + atomic single-use gate ----------

function emptyStore() {
  return { version: STORE_VERSION, records: {}, idempotency: {} };
}

function loadStore(storePath) {
  if (!fs.existsSync(storePath)) return { ok: true, store: emptyStore() };
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(storePath, "utf8"));
  } catch {
    return { ok: false, code: CODE.HOLD_STORE_UNREADABLE };
  }
  if (!isObj(parsed) || parsed.version !== STORE_VERSION || !isObj(parsed.records) || !isObj(parsed.idempotency)) {
    return { ok: false, code: CODE.HOLD_STORE_UNREADABLE };
  }
  return { ok: true, store: parsed };
}

function saveStore(storePath, store) {
  const dir = path.dirname(storePath);
  fs.mkdirSync(dir, { recursive: true });
  const payload = JSON.stringify(store, null, 2) + "\n";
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

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function acquireLock(lockDir, { waitMs = 1500, staleMs = 30000 } = {}) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      fs.mkdirSync(lockDir);
      fs.writeFileSync(path.join(lockDir, "owner"), `${process.pid}:${Date.now()}\n`, "utf8");
      return { ok: true };
    } catch (err) {
      if (err.code !== "EEXIST") return { ok: false, code: "LOCK_ERROR" };
      try {
        const stat = fs.statSync(lockDir);
        if (Date.now() - stat.mtimeMs > staleMs) {
          fs.rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch { /* lock disappeared; retry */ }
      if (Date.now() >= deadline) return { ok: false, code: CODE.HOLD_CONCURRENT_FULFILLMENT };
      sleepSync(15);
    }
  }
}

function releaseLock(lockDir) {
  try { fs.rmSync(lockDir, { recursive: true, force: true }); } catch { /* best effort */ }
}

function idempotencyHash(key) {
  return digestObject({ idempotencyKey: key });
}

function signReceiptPayload(payload, { keyId, privateKeyPem }) {
  const signature = signBytes(canonicalJson({ domain: RECEIPT_DOMAIN, version: ASSURANCE_VERSION, ...payload }), privateKeyPem);
  return { ...payload, keyId, signature };
}

export function issueReceipt(result, { keyId, privateKeyPem, issuedAt }) {
  const core = {
    schema: "coreguard.contract-snapshot.receipt/1",
    version: ASSURANCE_VERSION,
    issuedAt,
    status: result.status,
    code: result.code,
    executed: result.executed === true,
    executorCalls: Number.isInteger(result.executorCalls) ? result.executorCalls : 0,
    reconciliationRequired: result.reconciliationRequired === true,
    operationDigest: result.operationDigest || null,
    inputDigest: result.inputDigest || null,
    evidenceAssessment: result.evidenceAssessment || null,
    reasons: Array.isArray(result.reasons) ? result.reasons : [],
  };
  core.receiptId = digestObject(core);
  return signReceiptPayload(core, { keyId, privateKeyPem });
}

export function verifyReceipt(receipt, { registry, now } = {}) {
  if (!isObj(receipt) || typeof receipt.signature !== "string") return { ok: false, code: "RECEIPT_MALFORMED" };
  const { signature, keyId, ...unsigned } = receipt;
  // Recompute the id from the exact core fields listed in issueReceipt.
  const core = {
    schema: unsigned.schema,
    version: unsigned.version,
    issuedAt: unsigned.issuedAt,
    status: unsigned.status,
    code: unsigned.code,
    executed: unsigned.executed,
    executorCalls: unsigned.executorCalls,
    reconciliationRequired: unsigned.reconciliationRequired,
    operationDigest: unsigned.operationDigest,
    inputDigest: unsigned.inputDigest,
    evidenceAssessment: unsigned.evidenceAssessment,
    reasons: unsigned.reasons,
  };
  const id = digestObject(core);
  if (receipt.receiptId !== id) return { ok: false, code: "RECEIPT_ID_MISMATCH" };
  const expectedRole = unsigned.schema === "coreguard.contract-snapshot.receipt/1" ? ROLE.RECEIPT_SIGNER : null;
  const keyLookup = lookupKey(registry, keyId, expectedRole, now);
  if (!keyLookup.ok) return { ok: false, code: "RECEIPT_KEY_INVALID", detail: keyLookup.code };
  const message = canonicalJson({ domain: RECEIPT_DOMAIN, version: ASSURANCE_VERSION, ...unsigned });
  if (!verifyBytes(message, signature, keyLookup.key.publicKeyPem)) return { ok: false, code: "RECEIPT_SIGNATURE_INVALID" };
  return { ok: true, code: "RECEIPT_VERIFIED", receiptId: receipt.receiptId };
}

function baseResult(extra) {
  return {
    executed: false,
    executorCalls: 0,
    reconciliationRequired: false,
    executionReceipt: null,
    evidenceAssessment: null,
    reasons: [],
    ...extra,
  };
}

async function finalizeWithReceipt(result, receiptSigner, now) {
  if (!receiptSigner || typeof receiptSigner.privateKeyPem !== "string" || typeof receiptSigner.keyId !== "string") {
    throw new TypeError("receiptSigner { keyId, privateKeyPem } is required");
  }
  const inputDigest = result.inputDigest || null;
  const signed = issueReceipt({ ...result, inputDigest }, { ...receiptSigner, issuedAt: now });
  return { ...result, receipt: signed };
}

function verifyExecutorReceipt(envelope, { registry, now, contract, operationDigest }) {
  const check = verifyEvidenceEnvelope(envelope, { registry, now, checkFreshness: false });
  if (!check.ok) return { ok: false, code: check.code === "MALFORMED" ? CODE.UNKNOWN_EXECUTION_RECEIPT_MISSING : CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: check.detail };
  if (envelope.kind !== EVIDENCE_KIND.EXECUTION_RECEIPT) return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: "not an execution receipt" };
  const missing = checkFields(envelope.payload, EXEC_FIELDS);
  if (missing) return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: missing };
  const p = envelope.payload;
  if (p.status !== "COMPLETED") return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: `execution status is ${p.status}` };
  if (p.operationDigest !== operationDigest) return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: "execution receipt operationDigest mismatch" };
  for (const field of CONTRACT_FIELDS) {
    if (p[field] !== contract[field]) return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: `execution receipt ${field} mismatch` };
  }
  if (!(Number.isSafeInteger(p.completedAt) && p.completedAt <= now + 60)) {
    return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: "invalid completedAt" };
  }
  if (typeof p.executionId !== "string" || p.executionId.length === 0) {
    return { ok: false, code: CODE.UNKNOWN_EXECUTION_RECEIPT_INVALID, detail: "missing executionId" };
  }
  return { ok: true, code: "EXECUTION_RECEIPT_VERIFIED", receipt: clone(envelope) };
}

export async function runCase({
  input,
  registry,
  storePath,
  executor,
  now,
  receiptSigner,
  revocations = [],
  timeoutMs = 50,
  liveContextProvider = null,
  lockWaitMs = 1500,
  lockStaleMs = 30000,
} = {}) {
  if (!Number.isSafeInteger(now)) throw new TypeError("now (integer unix seconds) is required");
  if (typeof storePath !== "string" || storePath.length === 0) throw new TypeError("storePath is required");
  const inputDigest = digestObject(isObj(input) ? input : { invalid: true });
  const pre = evaluatePreExecution({ input, registry, now, revocations });
  const base = baseResult({ ...pre, inputDigest });
  if (pre.status !== STATUS.ALLOW) return finalizeWithReceipt(base, receiptSigner, now);

  const { contract, operationDigest } = pre;
  const idemHash = idempotencyHash(input.idempotencyKey);
  const lockDir = `${storePath}.lock.${operationDigest.slice(7, 27)}`;
  const lock = acquireLock(lockDir, { waitMs: lockWaitMs, staleMs: lockStaleMs });
  if (!lock.ok) {
    return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.HOLD, code: CODE.HOLD_CONCURRENT_FULFILLMENT, reasons: [{ code: CODE.HOLD_CONCURRENT_FULFILLMENT, detail: "another fulfillment attempt holds the operation lock" }], executorCalls: 0 }), receiptSigner, now);
  }
  try {
    const loaded = loadStore(storePath);
    if (!loaded.ok) {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.HOLD, code: loaded.code, reasons: [{ code: loaded.code, detail: "durable store is unreadable or invalid" }] }), receiptSigner, now);
    }
    const { store } = loaded;
    const existing = store.records[operationDigest];
    const mapped = store.idempotency[idemHash];

    if (mapped && mapped !== operationDigest) {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.HOLD, code: CODE.HOLD_IDEMPOTENCY_CONFLICT, reasons: [{ code: CODE.HOLD_IDEMPOTENCY_CONFLICT, detail: "idempotency key is bound to a different operation" }] }), receiptSigner, now);
    }
    if (existing && existing.status === "EXECUTED") {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.DENY, code: CODE.DENY_DUPLICATE_FULFILLMENT, reasons: [{ code: CODE.DENY_DUPLICATE_FULFILLMENT, detail: `operation already executed under executionId ${existing.executionId}` }], operationDigest }), receiptSigner, now);
    }
    if (existing && existing.status === "UNKNOWN") {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.UNKNOWN, code: CODE.UNKNOWN_RECONCILIATION_REQUIRED, reconciliationRequired: true, reasons: [{ code: CODE.UNKNOWN_RECONCILIATION_REQUIRED, detail: `previous attempt is unresolved (${existing.reason || "unknown"})` }], operationDigest }), receiptSigner, now);
    }
    if (existing && existing.status === "IN_PROGRESS") {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.UNKNOWN, code: CODE.UNKNOWN_RECONCILIATION_REQUIRED, reconciliationRequired: true, reasons: [{ code: CODE.UNKNOWN_RECONCILIATION_REQUIRED, detail: "a previous attempt stopped before recording an outcome" }], operationDigest }), receiptSigner, now);
    }
    if (existing && existing.status === "RECONCILED_FULFILLED") {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.DENY, code: CODE.DENY_DUPLICATE_FULFILLMENT, reasons: [{ code: CODE.DENY_DUPLICATE_FULFILLMENT, detail: "operation was reconciled as fulfilled" }], operationDigest }), receiptSigner, now);
    }
    if (mapped === operationDigest && existing && ["RECONCILED_NOT_FULFILLED", "NOT_EXECUTED"].includes(existing.status)) {
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.HOLD, code: CODE.HOLD_IDEMPOTENCY_CONFLICT, reasons: [{ code: CODE.HOLD_IDEMPOTENCY_CONFLICT, detail: "use a fresh idempotency key for a new attempt after a closed attempt" }], operationDigest }), receiptSigner, now);
    }

    // Atomic durable claim before any executor call.
    store.records[operationDigest] = {
      status: "IN_PROGRESS",
      operationDigest,
      idempotencyKeyHash: idemHash,
      authorizationId: input.authorization.payload.authorizationId,
      contract,
      claimedAt: now,
      attempts: ((existing && existing.attempts) || 0) + 1,
    };
    store.idempotency[idemHash] = operationDigest;
    saveStore(storePath, store);

    // Boundary re-check immediately before invoking the executor. A decision
    // made earlier is not permission to execute after expiry, revocation or a
    // changed contract/report context.
    let live = { now };
    if (typeof liveContextProvider === "function") {
      try {
        const supplied = await liveContextProvider({ contract: clone(contract), operationDigest, authorizationId: input.authorization.payload.authorizationId });
        if (!isObj(supplied) || !Number.isSafeInteger(supplied.now)) throw new Error("live context must return integer now");
        live = supplied;
      } catch (err) {
        store.records[operationDigest] = { ...store.records[operationDigest], status: "NOT_EXECUTED", reason: "LIVE_CONTEXT_UNAVAILABLE", recordedAt: now };
        saveStore(storePath, store);
        return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: STATUS.HOLD, code: CODE.HOLD_CONTEXT_CHANGED_BEFORE_EXECUTION, reasons: [{ code: CODE.HOLD_CONTEXT_CHANGED_BEFORE_EXECUTION, detail: "live execution context unavailable" }], operationDigest }), receiptSigner, now);
      }
    }
    const boundaryRefusal = (() => {
      const authPayload = input.authorization.payload;
      const liveRevocations = Array.isArray(live.revocations) ? live.revocations : [];
      if (liveRevocations.includes(authPayload.authorizationId)) {
        return { status: STATUS.DENY, code: CODE.DENY_AUTHORIZATION_REVOKED_AT_BOUNDARY, detail: "authorization revoked before execution" };
      }
      if (live.now >= authPayload.expiresAt) {
        return { status: STATUS.DENY, code: CODE.DENY_AUTHORIZATION_EXPIRED_AT_BOUNDARY, detail: "authorization expired before execution" };
      }
      if (isObj(live.contract)) {
        for (const field of CONTRACT_FIELDS) {
          if (live.contract[field] !== contract[field]) {
            return { status: STATUS.HOLD, code: CODE.HOLD_CONTEXT_CHANGED_BEFORE_EXECUTION, detail: `contract ${field} changed before execution` };
          }
        }
      }
      return null;
    })();
    if (boundaryRefusal) {
      store.records[operationDigest] = {
        ...store.records[operationDigest],
        status: "NOT_EXECUTED",
        reason: boundaryRefusal.code,
        recordedAt: now,
      };
      saveStore(storePath, store);
      return finalizeWithReceipt(baseResult({ ...pre, inputDigest, status: boundaryRefusal.status, code: boundaryRefusal.code, reasons: [{ code: boundaryRefusal.code, detail: boundaryRefusal.detail }], operationDigest }), receiptSigner, now);
    }

    // Invoke the executor exactly once. Count it before the call because a
    // side effect may already happen even if the call later times out.
    let executorCalls = 0;
    let outcome;
    let timer = null;
    const liveNow = live.now;
    try {
      executorCalls = 1;
      const executionPromise = Promise.resolve().then(() =>
        executor({
          contract: clone(contract),
          operationDigest,
          authorizationId: input.authorization.payload.authorizationId,
          idempotencyKey: input.idempotencyKey,
          now: liveNow,
        })
      );
      const timeoutPromise = new Promise((resolve) => {
        timer = setTimeout(() => resolve({ __cgTimeout: true }), timeoutMs);
      });
      const settled = await Promise.race([
        executionPromise.then((value) => ({ ok: true, value }), (error) => ({ ok: false, error })),
        timeoutPromise,
      ]);
      if (settled && settled.__cgTimeout) outcome = { timedOut: true };
      else outcome = settled;
    } catch (error) {
      outcome = { ok: false, error };
    } finally {
      if (timer !== null) clearTimeout(timer);
    }

    let result;
    if (outcome && outcome.timedOut) {
      store.records[operationDigest] = {
        ...store.records[operationDigest],
        status: "UNKNOWN",
        reason: CODE.UNKNOWN_EXECUTOR_TIMEOUT,
        executorCalls,
        recordedAt: liveNow,
      };
      saveStore(storePath, store);
      result = baseResult({
        ...pre, inputDigest, operationDigest, status: STATUS.UNKNOWN, code: CODE.UNKNOWN_EXECUTOR_TIMEOUT,
        executed: false, executorCalls, reconciliationRequired: true,
        reasons: [{ code: CODE.UNKNOWN_EXECUTOR_TIMEOUT, detail: "executor did not return before timeout; side effects may have occurred" }],
      });
    } else if (!outcome || outcome.ok === false) {
      store.records[operationDigest] = {
        ...store.records[operationDigest],
        status: "UNKNOWN",
        reason: CODE.UNKNOWN_EXECUTOR_ERROR,
        executorCalls,
        recordedAt: liveNow,
      };
      saveStore(storePath, store);
      result = baseResult({
        ...pre, inputDigest, operationDigest, status: STATUS.UNKNOWN, code: CODE.UNKNOWN_EXECUTOR_ERROR,
        executed: false, executorCalls, reconciliationRequired: true,
        reasons: [{ code: CODE.UNKNOWN_EXECUTOR_ERROR, detail: "executor threw; side effects may have occurred" }],
      });
    } else {
      const value = outcome.value;
      const envelope = isObj(value) ? value.executionReceipt : null;
      if (!isObj(envelope)) {
        store.records[operationDigest] = {
          ...store.records[operationDigest],
          status: "UNKNOWN",
          reason: CODE.UNKNOWN_EXECUTION_RECEIPT_MISSING,
          executorCalls,
          recordedAt: liveNow,
        };
        saveStore(storePath, store);
        result = baseResult({
          ...pre, inputDigest, operationDigest, status: STATUS.UNKNOWN, code: CODE.UNKNOWN_EXECUTION_RECEIPT_MISSING,
          executed: false, executorCalls, reconciliationRequired: true,
          reasons: [{ code: CODE.UNKNOWN_EXECUTION_RECEIPT_MISSING, detail: "executor returned without a signed execution receipt; success is not established" }],
        });
      } else {
        const checked = verifyExecutorReceipt(envelope, { registry, now: liveNow, contract, operationDigest });
        if (!checked.ok) {
          store.records[operationDigest] = {
            ...store.records[operationDigest],
            status: "UNKNOWN",
            reason: checked.code,
            executorCalls,
            recordedAt: liveNow,
          };
          saveStore(storePath, store);
          result = baseResult({
            ...pre, inputDigest, operationDigest, status: STATUS.UNKNOWN, code: checked.code,
            executed: false, executorCalls, reconciliationRequired: true,
            reasons: [{ code: checked.code, detail: checked.detail || "execution receipt failed verification" }],
          });
        } else {
          store.records[operationDigest] = {
            ...store.records[operationDigest],
            status: "EXECUTED",
            executionId: envelope.payload.executionId,
            executionReceipt: checked.receipt,
            executorCalls,
            recordedAt: liveNow,
          };
          saveStore(storePath, store);
          result = baseResult({
            ...pre, inputDigest, operationDigest, status: STATUS.ALLOW, code: CODE.EXECUTED_RECEIPT_VERIFIED,
            executed: true, executorCalls, reconciliationRequired: false,
            executionReceipt: checked.receipt,
            reasons: [],
          });
        }
      }
    }
    return finalizeWithReceipt(result, receiptSigner, now);
  } finally {
    releaseLock(lockDir);
  }
}

export function reconcileCase({
  storePath,
  contract,
  envelope,
  registry,
  now,
  receiptSigner,
  operationDigest = null,
} = {}) {
  if (!Number.isSafeInteger(now)) throw new TypeError("now (integer unix seconds) is required");
  if (typeof storePath !== "string" || storePath.length === 0) throw new TypeError("storePath is required");
  const normalized = normalizeContract(contract);
  if (!normalized) throw new TypeError("contract is required");
  const opDigest = operationDigest || digestObject(normalized);
  const inputDigest = digestObject({ contract: normalized, realm: "reconciliation" });
  const sign = (result) => {
    const signed = issueReceipt({ ...result, inputDigest, operationDigest: opDigest }, { ...receiptSigner, issuedAt: now });
    return { ...result, receipt: signed };
  };
  const refuse = (status, code, detail, extra = {}) =>
    sign(baseResult({ status, code, reasons: [{ code, detail }], operationDigest: opDigest, ...extra }));

  const check = verifyEvidenceEnvelope(envelope, { registry, now, checkFreshness: false });
  if (!check.ok || envelope.kind !== EVIDENCE_KIND.RECONCILIATION_EVIDENCE) {
    return refuse(STATUS.HOLD, CODE.HOLD_RECONCILIATION_EVIDENCE_INVALID, check.detail || "not a reconciliation evidence envelope");
  }
  const missing = checkFields(envelope.payload, RECON_FIELDS);
  if (missing) return refuse(STATUS.HOLD, CODE.HOLD_RECONCILIATION_EVIDENCE_INVALID, missing);
  const p = envelope.payload;
  if (!["FULFILLED", "NOT_FULFILLED", "INCONCLUSIVE"].includes(p.outcome)) {
    return refuse(STATUS.HOLD, CODE.HOLD_RECONCILIATION_EVIDENCE_INVALID, "outcome must be FULFILLED, NOT_FULFILLED or INCONCLUSIVE");
  }
  for (const field of CONTRACT_FIELDS) {
    if (p[field] !== normalized[field]) {
      return refuse(STATUS.HOLD, CODE.HOLD_RECONCILIATION_EVIDENCE_INVALID, `reconciliation ${field} does not match the contract`);
    }
  }

  const lockDir = `${storePath}.lock.${opDigest.slice(7, 27)}`;
  const lock = acquireLock(lockDir);
  if (!lock.ok) return refuse(STATUS.HOLD, CODE.HOLD_CONCURRENT_FULFILLMENT, "operation lock is held by another attempt");
  try {
    const loaded = loadStore(storePath);
    if (!loaded.ok) return refuse(STATUS.HOLD, loaded.code, "durable store is unreadable or invalid");
    const { store } = loaded;
    const record = store.records[opDigest];
    if (!record) return refuse(STATUS.DENY, CODE.RECONCILIATION_NO_RECORD, "no attempt exists for this operation");
    if (record.status === "EXECUTED" || record.status === "RECONCILED_FULFILLED") {
      return refuse(STATUS.DENY, CODE.DENY_RECONCILIATION_NOT_APPLICABLE, `operation status is ${record.status}`);
    }
    if (!["UNKNOWN", "IN_PROGRESS"].includes(record.status)) {
      return refuse(STATUS.DENY, CODE.DENY_RECONCILIATION_NOT_APPLICABLE, `operation status is ${record.status}`);
    }
    record.reconciliation = { outcome: p.outcome, evidenceRef: p.evidenceRef, envelope: clone(envelope), recordedAt: now };
    if (p.outcome === "INCONCLUSIVE") {
      record.status = "UNKNOWN";
      store.records[opDigest] = record;
      saveStore(storePath, store);
      return refuse(STATUS.UNKNOWN, CODE.UNKNOWN_RECONCILIATION_INCONCLUSIVE, "reconciliation evidence did not establish the outcome", { reconciliationRequired: true });
    }
    if (p.outcome === "FULFILLED") {
      record.status = "RECONCILED_FULFILLED";
      store.records[opDigest] = record;
      saveStore(storePath, store);
      return sign(baseResult({
        status: STATUS.RECONCILED_FULFILLED,
        code: CODE.RECONCILIATION_FULFILLED,
        executed: true,
        executorCalls: Number.isInteger(record.executorCalls) ? record.executorCalls : 0,
        reconciliationRequired: false,
        operationDigest: opDigest,
        reasons: [],
      }));
    }
    record.status = "RECONCILED_NOT_FULFILLED";
    store.records[opDigest] = record;
    saveStore(storePath, store);
    return sign(baseResult({
      status: STATUS.RECONCILED_NOT_FULFILLED,
      code: CODE.RECONCILIATION_NOT_FULFILLED,
      executed: false,
      executorCalls: Number.isInteger(record.executorCalls) ? record.executorCalls : 0,
      reconciliationRequired: false,
      operationDigest: opDigest,
      reasons: [],
    }));
  } finally {
    releaseLock(lockDir);
  }
}

export const CONTRACT_FIELDS_PUBLIC = CONTRACT_FIELDS;
