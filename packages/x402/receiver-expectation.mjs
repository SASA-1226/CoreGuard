/**
 * receiver-expectation.mjs -- CG-X402-RE/1, the receiver-bound expectation
 * profile for x402 #4774.
 *
 * The profile grades one question only: did the receiver compare the delivered
 * bytes and the producer against expectations it held before settlement, and
 * did an exact match occur? It does not grade payment settlement, whether
 * delivery happened, agreement compliance, or semantic correctness. Those are
 * separate properties and stay named separately in the result.
 *
 * Boundary (standing):
 *   - offline and synthetic: no network, no wallet, no chain read, no payment;
 *   - a valid responder signature proves who signed the receipt, not that the
 *     receiver's pre-settlement expectation was met;
 *   - missing, check-time-fetched and recovery-only expectations fail closed;
 *   - dynamic output bytes need not exist before execution, so an output digest
 *     is recorded as bound, never as a pre-settlement match;
 *   - VERIFIED != SAFE; PASS != SAFE.
 */
import { createPublicKey, sign, verify } from "node:crypto";
import { jcs, publicKeyId, sha256Hex } from "./delivery-recovery.mjs";

export const RE_SPEC = "CG-X402-RE/1";
export const RE_PROFILE = "x402-receiver-bound-expectation";
export const RE_SIGN_DOMAIN = "CG-X402-RE/1:RECEIPT";
export const RE_BOUNDARY =
  "Offline receiver-bound expectation evaluation only: no network, no wallet, no chain read, no payment, no delivery. " +
  "A match here is not a safety claim. VERIFIED != SAFE; PASS != SAFE.";

export const RE_STATUSES = Object.freeze(["MATCH", "REFUSED", "BOUND", "UNDETERMINED"]);
export const RE_PROFILE_TYPES = Object.freeze(["pre-existing-artifact", "dynamic-output", "recovery"]);

export const RE_REQUIRED = Object.freeze({
  "pre-existing-artifact": Object.freeze([
    "expectedArtifactDigest",
    "authorizedPreparerIds",
    "requestDigest",
    "purchaseTermsDigest",
  ]),
  "dynamic-output": Object.freeze([
    "authorizedPreparerIds",
    "requestDigest",
    "inputDigest",
    "service",
    "operation",
    "version",
    "purchaseTermsDigest",
    "fulfillmentTermsDigest",
    "acceptanceCriteria",
  ]),
  recovery: Object.freeze([
    "expectedArtifactDigest",
    "authorizedPreparerIds",
    "requestDigest",
    "purchaseTermsDigest",
  ]),
});

export const RE_SOURCE = Object.freeze({
  BUYER_HELD: "buyer_held_before_settlement",
  FETCHED_AT_CHECK: "fetched_at_check_time",
  RECOVERY_ONLY: "recovery_response_only",
  UNAVAILABLE: "unavailable",
});

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isDigest(value) {
  return typeof value === "string" && DIGEST_RE.test(value);
}

function uniqueSorted(values) {
  return [...new Set(values)].sort();
}

function missingCodeFor(field) {
  if (field === "expectedArtifactDigest") return "EXPECTED_DIGEST_MISSING";
  if (field === "authorizedPreparerIds") return "PREPARER_ID_MISSING";
  if (field === "acceptanceCriteria") return "ACCEPTANCE_CRITERIA_MISSING";
  return "REQUEST_BINDING_MISSING";
}

function fieldValueProblem(field, entry) {
  if (!isObject(entry) || !Object.prototype.hasOwnProperty.call(entry, "value")) {
    return "entry has no value";
  }
  const value = entry.value;
  switch (field) {
    case "expectedArtifactDigest":
    case "requestDigest":
    case "inputDigest":
    case "purchaseTermsDigest":
    case "fulfillmentTermsDigest":
      return isDigest(value) ? null : "value must be sha256:<64 lowercase hex>";
    case "authorizedPreparerIds":
      return Array.isArray(value) && value.length > 0 && value.every(isNonEmptyString)
        ? null
        : "value must be a non-empty array of preparer ids";
    case "service":
    case "operation":
    case "version":
      return isNonEmptyString(value) ? null : "value must be a non-empty string";
    case "acceptanceCriteria":
      if (!isObject(value)) return "value must be an object with id, version and digest";
      if (!isNonEmptyString(value.id) || !isNonEmptyString(value.version) || !isDigest(value.digest)) {
        return "value requires id, version and sha256 digest";
      }
      return null;
    default:
      return "unknown expectation field";
  }
}

function isBuyerHeld(entry) {
  return isObject(entry) &&
    entry.source === RE_SOURCE.BUYER_HELD &&
    entry.establishedAt === "before_settlement";
}

function decodeCanonicalBase64(data) {
  if (typeof data !== "string" || !BASE64_RE.test(data)) return null;
  const bytes = Buffer.from(data, "base64");
  return bytes.toString("base64") === data ? bytes : null;
}

function canonicalAcceptance(criteria) {
  if (!isObject(criteria)) return null;
  if (!isNonEmptyString(criteria.id) || !isNonEmptyString(criteria.version) || !isDigest(criteria.digest)) {
    return null;
  }
  return { id: criteria.id, version: criteria.version, digest: criteria.digest };
}

function equalAcceptance(expected, actual) {
  const e = canonicalAcceptance(expected);
  const a = canonicalAcceptance(actual);
  if (e === null || a === null) return false;
  return e.id === a.id && e.version === a.version && e.digest === a.digest;
}

function scopeFor(code) {
  if (code === "DELIVERED_BYTES_DIGEST_MISMATCH" || code === "MALFORMED_DELIVERED_BYTES") return "delivery";
  if (code === "RECEIPT_STRUCTURE_INVALID" || code === "RECEIPT_SIGNATURE_INVALID" ||
      code === "RECEIPT_SIGNATURE_UNVERIFIED") return "receipt";
  if (code === "RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF") return "recovery_evidence_boundary";
  return "expectation_pin";
}

/** Deterministic digest of a JSON value under RFC 8785-style JCS. */
export function expectationDigest(value) {
  return "sha256:" + sha256Hex(Buffer.from(jcs(value), "utf8"));
}

/** Verify an Ed25519 receipt signature over the domain-separated JCS body. */
export function verifyExpectationReceiptSignature(receipt, publicKeyPem) {
  if (!isObject(receipt) || !isNonEmptyString(receipt.signature)) {
    return { result: "NOT_RUN", detail: "receipt is unsigned" };
  }
  if (!isObject(receipt.signer) || receipt.signer.algorithm !== "Ed25519") {
    return { result: "FAIL", detail: "receipt.signer must declare Ed25519" };
  }
  if (!publicKeyPem) return { result: "NOT_RUN", detail: "no verification public key supplied" };
  try {
    const key = createPublicKey(publicKeyPem);
    const expectedKeyId = publicKeyId(publicKeyPem);
    if (receipt.signer.keyId !== expectedKeyId) {
      return { result: "FAIL", detail: `receipt signer.keyId ${receipt.signer.keyId} != public key ${expectedKeyId}` };
    }
    const { signature, ...body } = receipt;
    const payload = Buffer.from(`${RE_SIGN_DOMAIN}\n${jcs(body)}`, "utf8");
    const signatureBytes = Buffer.from(signature, "base64");
    if (signatureBytes.toString("base64") !== signature) {
      return { result: "FAIL", detail: "receipt signature is not canonical base64" };
    }
    const ok = verify(null, payload, key, signatureBytes);
    return ok
      ? { result: "PASS", detail: "Ed25519 receipt signature matches the signed body" }
      : { result: "FAIL", detail: "Ed25519 receipt signature does not match the signed body" };
  } catch (error) {
    return { result: "FAIL", detail: `receipt signature verification failed: ${error.message}` };
  }
}

/** Sign a receipt body for synthetic fixtures. The signature is over JCS bytes. */
export function signExpectationReceipt({ receipt, privateKeyPem, keyId = null } = {}) {
  if (!isObject(receipt)) throw new TypeError("signExpectationReceipt: receipt is required");
  if (receipt.signature !== undefined) throw new TypeError("signExpectationReceipt: receipt is already signed");
  const signer = { algorithm: "Ed25519", keyId: keyId ?? publicKeyId(privateKeyPem) };
  const body = { ...receipt, signer };
  const payload = Buffer.from(`${RE_SIGN_DOMAIN}\n${jcs(body)}`, "utf8");
  return Object.freeze({ ...body, signature: sign(null, payload, privateKeyPem).toString("base64") });
}

/**
 * Evaluate one synthetic case. The receiver expectation and the responder
 * receipt are separate inputs. No field of the receipt is ever used as a
 * fallback for a missing receiver expectation.
 */
export function evaluateReceiverExpectation({
  caseId = null,
  profile,
  receiverExpectation,
  receipt,
  deliveredBytes,
  verificationPublicKeyPem = null,
} = {}) {
  const checks = [];
  const codes = [];
  const boundaries = [];
  const addCheck = (id, name, result, detail) => {
    checks.push(Object.freeze({ id, name, result, detail }));
  };
  const addCode = (code) => codes.push(code);
  const addBoundary = (code) => boundaries.push(code);
  const baseResult = (status, extras = {}) => {
    const sortedCodes = uniqueSorted(codes);
    const sortedBoundaries = uniqueSorted(boundaries);
    const primaryCode = sortedCodes[0] ?? sortedBoundaries[0] ?? null;
    const failure = primaryCode === null
      ? null
      : Object.freeze({
          code: primaryCode,
          scope: scopeFor(primaryCode),
          isDeliveryFailure: primaryCode === "DELIVERED_BYTES_DIGEST_MISMATCH" ||
            primaryCode === "MALFORMED_DELIVERED_BYTES",
        });
    return Object.freeze({
      spec: RE_SPEC,
      profile: profile ?? null,
      caseId,
      status,
      boundary: RE_BOUNDARY,
      failure,
      codes: Object.freeze(sortedCodes),
      evidenceBoundaries: Object.freeze(sortedBoundaries),
      checks: Object.freeze(checks),
      ...extras,
    });
  };

  const requiredFields = RE_REQUIRED[profile];
  if (!Array.isArray(requiredFields)) {
    addCheck("RE0", "PROFILE", "FAIL", `unsupported profile ${JSON.stringify(profile)}`);
    addCode("UNSUPPORTED_PROFILE");
    return baseResult("REFUSED", {
      expectationCoverage: null,
      properties: null,
      observed: null,
    });
  }

  const receiptOk = isObject(receipt) &&
    receipt.spec === RE_SPEC &&
    receipt.profile === profile &&
    isNonEmptyString(receipt.receiptId);
  addCheck("RE1", "RECEIPT_STRUCTURE", receiptOk ? "PASS" : "FAIL",
    receiptOk ? "receipt identity and profile fields are present" : "receipt spec/profile/receiptId is invalid");
  if (!receiptOk) addCode("RECEIPT_STRUCTURE_INVALID");

  const signature = verificationPublicKeyPem === null
    ? { result: "NOT_RUN", detail: "no verification public key supplied" }
    : verifyExpectationReceiptSignature(receipt, verificationPublicKeyPem);
  addCheck("RE2", "RECEIPT_SIGNATURE", signature.result, signature.detail);
  if (signature.result === "NOT_RUN") addCode("RECEIPT_SIGNATURE_UNVERIFIED");
  if (signature.result === "FAIL") addCode("RECEIPT_SIGNATURE_INVALID");

  let bytes = null;
  if (isObject(deliveredBytes) && deliveredBytes.encoding === "base64") {
    bytes = decodeCanonicalBase64(deliveredBytes.data);
  }
  if (bytes === null) addCode("MALFORMED_DELIVERED_BYTES");
  const actualDigest = bytes === null ? null : "sha256:" + sha256Hex(bytes);

  const declaredArtifact = isObject(receipt?.artifact) ? receipt.artifact : null;
  const declaredDigest = declaredArtifact?.sha256 ?? null;
  const integrityOk = bytes !== null &&
    declaredDigest === actualDigest &&
    Number.isInteger(declaredArtifact?.bytes) &&
    declaredArtifact.bytes === bytes.length;
  addCheck("RE3", "DELIVERED_BYTES_INTEGRITY", integrityOk ? "PASS" : "FAIL",
    integrityOk
      ? "receipt-declared digest and byte length match the exact delivered bytes"
      : "receipt-declared digest/length does not match the exact delivered bytes");
  if (!integrityOk) addCode("DELIVERED_BYTES_DIGEST_MISMATCH");

  const entries = isObject(receiverExpectation?.entries) ? receiverExpectation.entries : {};
  const independentlyEstablished = [];
  const notIndependentlyEstablished = [];
  const unavailable = [];
  const sourceTiming = {};
  let recoveryBoundary = false;

  for (const field of requiredFields) {
    const entry = entries[field];
    if (profile === "recovery" && field === "expectedArtifactDigest" &&
        (!isObject(entry) || entry.source === RE_SOURCE.RECOVERY_ONLY)) {
      recoveryBoundary = true;
      unavailable.push(Object.freeze({
        field,
        reason: (isObject(entry) && isNonEmptyString(entry.reason))
          ? entry.reason
          : "original_paid_response_lost_before_digest",
        source: RE_SOURCE.RECOVERY_ONLY,
      }));
      sourceTiming[field] = {
        source: isObject(entry) && isNonEmptyString(entry.source) ? entry.source : RE_SOURCE.RECOVERY_ONLY,
        establishedAt: isObject(entry) && isNonEmptyString(entry.establishedAt) ? entry.establishedAt : "original_fulfillment_unavailable",
      };
      continue;
    }
    if (!isObject(entry)) {
      addCode(missingCodeFor(field));
      unavailable.push(Object.freeze({ field, reason: "missing_receiver_expectation" }));
      continue;
    }
    sourceTiming[field] = {
      source: isNonEmptyString(entry.source) ? entry.source : "unspecified",
      establishedAt: isNonEmptyString(entry.establishedAt) ? entry.establishedAt : "unspecified",
    };
    const valueProblem = fieldValueProblem(field, entry);
    if (valueProblem !== null) {
      addCode(missingCodeFor(field));
      unavailable.push(Object.freeze({ field, reason: valueProblem }));
      continue;
    }
    if (!isBuyerHeld(entry)) {
      addCode("EXPECTATION_NOT_RECEIVER_HELD");
      notIndependentlyEstablished.push(Object.freeze({
        field,
        source: sourceTiming[field].source,
        establishedAt: sourceTiming[field].establishedAt,
      }));
      unavailable.push(Object.freeze({
        field,
        reason: "not_buyer_held_before_settlement",
        source: sourceTiming[field].source,
      }));
      continue;
    }
    independentlyEstablished.push(field);
  }

  if (profile === "dynamic-output") {
    const dynamicEntry = entries.expectedArtifactDigest;
    sourceTiming.expectedArtifactDigest = {
      source: isObject(dynamicEntry) && isNonEmptyString(dynamicEntry.source)
        ? dynamicEntry.source
        : RE_SOURCE.UNAVAILABLE,
      establishedAt: isObject(dynamicEntry) && isNonEmptyString(dynamicEntry.establishedAt)
        ? dynamicEntry.establishedAt
        : "not_applicable",
      status: isObject(dynamicEntry) && isNonEmptyString(dynamicEntry.status)
        ? dynamicEntry.status
        : "INHERENTLY_UNAVAILABLE_BEFORE_EXECUTION",
    };
    unavailable.push(Object.freeze({
      field: "expectedArtifactDigest",
      reason: isObject(dynamicEntry) && isNonEmptyString(dynamicEntry.reason)
        ? dynamicEntry.reason
        : "inherently_unavailable_before_execution",
      status: sourceTiming.expectedArtifactDigest.status,
      source: sourceTiming.expectedArtifactDigest.source,
    }));
  }

  if (recoveryBoundary) addBoundary("RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF");

  let expectedDigestResult = "NOT_RUN";
  let outputDigestPreSettlement = profile === "dynamic-output"
    ? "NOT_APPLICABLE_INHERENTLY_UNAVAILABLE"
    : profile === "recovery" ? "NOT_ESTABLISHED" : "NOT_RUN";

  for (const field of independentlyEstablished) {
    const value = entries[field].value;
    if (field === "expectedArtifactDigest") {
      if (actualDigest === null) {
        addCheck("RE4", "EXPECTED_ARTIFACT_DIGEST", "NOT_RUN", "delivered bytes are unavailable");
      } else if (actualDigest === value) {
        expectedDigestResult = "PASS";
        outputDigestPreSettlement = "MATCH";
        addCheck("RE4", "EXPECTED_ARTIFACT_DIGEST", "PASS",
          "digest of exact delivered bytes equals the receiver-held expected digest");
      } else {
        expectedDigestResult = "FAIL";
        outputDigestPreSettlement = "MISMATCH";
        addCode("EXPECTED_DIGEST_MISMATCH");
        addCheck("RE4", "EXPECTED_ARTIFACT_DIGEST", "FAIL",
          `delivered bytes digest ${actualDigest} != receiver-held expected digest ${value}`);
      }
    } else if (field === "authorizedPreparerIds") {
      const ok = isNonEmptyString(receipt?.producerId) && value.includes(receipt.producerId);
      if (!ok) addCode("PREPARER_ID_MISMATCH");
      addCheck("RE5", "AUTHORIZED_PREPARER", ok ? "PASS" : "FAIL",
        ok ? `producer ${receipt.producerId} is in the receiver-held authorized set`
          : `producer ${JSON.stringify(receipt?.producerId ?? null)} is not in the receiver-held authorized set`);
    } else if (field === "acceptanceCriteria") {
      const ok = equalAcceptance(value, receipt?.acceptanceCriteria);
      if (!ok) addCode("ACCEPTANCE_CRITERIA_MISMATCH");
      addCheck("RE10", "ACCEPTANCE_CRITERIA_BINDING", ok ? "PASS" : "FAIL",
        ok ? "acceptance criteria id, version and digest match the receiver-held commitment"
          : "receipt acceptance criteria differ from the receiver-held commitment");
    } else if (field === "requestDigest") {
      const ok = receipt?.requestDigest === value;
      if (!ok) addCode("REQUEST_BINDING_MISMATCH");
      addCheck("RE6", "REQUEST_BINDING", ok ? "PASS" : "FAIL",
        ok ? "receipt request digest matches the receiver-held request digest"
          : "receipt request digest differs from the receiver-held request digest");
    } else if (field === "inputDigest") {
      const ok = receipt?.inputDigest === value;
      if (!ok) addCode("REQUEST_BINDING_MISMATCH");
      addCheck("RE9", "INPUT_BINDING", ok ? "PASS" : "FAIL",
        ok ? "receipt input digest matches the receiver-held input digest"
          : "receipt input digest differs from the receiver-held input digest");
    } else if (field === "purchaseTermsDigest") {
      const ok = receipt?.purchaseTermsDigest === value;
      if (!ok) addCode("REQUEST_BINDING_MISMATCH");
      addCheck("RE7", "PURCHASE_TERMS_BINDING", ok ? "PASS" : "FAIL",
        ok ? "receipt purchase terms digest matches the receiver-held terms"
          : "receipt purchase terms digest differs from the receiver-held terms");
    } else if (field === "fulfillmentTermsDigest") {
      const ok = receipt?.fulfillmentTermsDigest === value;
      if (!ok) addCode("REQUEST_BINDING_MISMATCH");
      addCheck("RE8", "FULFILLMENT_TERMS_BINDING", ok ? "PASS" : "FAIL",
        ok ? "receipt fulfillment terms digest matches the receiver-held terms"
          : "receipt fulfillment terms digest differs from the receiver-held terms");
    } else if (field === "service" || field === "operation" || field === "version") {
      const ok = receipt?.[field] === value;
      if (!ok) addCode("REQUEST_BINDING_MISMATCH");
      const checkId = field === "service" ? "RE11" : field === "operation" ? "RE12" : "RE13";
      addCheck(checkId, "SERVICE_OPERATION_VERSION_BINDING", ok ? "PASS" : "FAIL",
        ok ? `receipt ${field} matches the receiver-held value`
          : `receipt ${field} ${JSON.stringify(receipt?.[field] ?? null)} != receiver-held ${JSON.stringify(value)}`);
    }
  }

  if (isObject(receipt) && (receipt.acceptanceCriteria !== undefined || receipt.comparator !== undefined)) {
    const comparatorOk = isObject(receipt.comparator) &&
      isNonEmptyString(receipt.comparator.id) &&
      isNonEmptyString(receipt.comparator.version);
    addCheck("RE14", "COMPARATOR_RECORDED", comparatorOk ? "PASS" : "NOT_RUN",
      comparatorOk
        ? `comparator ${receipt.comparator.id}@${receipt.comparator.version} is recorded; agreement compliance is a separate property`
        : "no comparator id/version recorded; agreement compliance is not graded here");
  }

  let outputDigestBound = null;
  if (profile === "dynamic-output") {
    outputDigestBound = isObject(receipt) && receipt.outputDigestSource === "original_fulfillment_record";
    if (!outputDigestBound) addCode("OUTPUT_DIGEST_NOT_BOUND_TO_ORIGINAL_FULFILLMENT_RECORD");
    addCheck("RE15", "OUTPUT_DIGEST_BOUND_IN_ORIGINAL_FULFILLMENT_RECORD",
      outputDigestBound ? "PASS" : "FAIL",
      outputDigestBound
        ? "output digest is carried by the original fulfillment record; it is not claimed as a pre-settlement match"
        : "output digest is not bound to an original fulfillment record");
  }

  let recoveryOriginalProof = "NOT_APPLICABLE";
  if (profile === "recovery") {
    if (recoveryBoundary || (isObject(receipt) && receipt.outputDigestSource === RE_SOURCE.RECOVERY_ONLY)) {
      recoveryOriginalProof = "NOT_ESTABLISHED";
      if (!recoveryBoundary) addBoundary("RECOVERY_SUPPLIED_DIGEST_NOT_ORIGINAL_PROOF");
      addCheck("RE16", "RECOVERY_ORIGINAL_DIGEST_PROOF", "NOT_ESTABLISHED",
        "digest supplied only by the recovery response cannot establish that recovered bytes are the original bytes");
    } else if (expectedDigestResult === "PASS") {
      recoveryOriginalProof = "MATCHES_RECEIVER_HELD_EXPECTATION";
      addCheck("RE16", "RECOVERY_ORIGINAL_DIGEST_PROOF", "PASS",
        "recovered bytes match a receiver-held expected digest established independently");
    } else {
      addCheck("RE16", "RECOVERY_ORIGINAL_DIGEST_PROOF", "NOT_RUN",
        "no independent original digest was available for comparison");
    }
  }

  const sortedCodes = uniqueSorted(codes);
  const sortedBoundaries = uniqueSorted(boundaries);
  let status;
  if (sortedCodes.length > 0) status = "REFUSED";
  else if (profile === "dynamic-output") status = "BOUND";
  else if (profile === "recovery") status = sortedBoundaries.length > 0 ? "UNDETERMINED" : "MATCH";
  else status = "MATCH";

  const expectedDigestProperty = profile === "pre-existing-artifact" || profile === "dynamic-output"
    ? expectedDigestResult
    : "NOT_RUN";

  const properties = Object.freeze({
    receiptSignature: signature.result,
    deliveredBytesIntegrity: integrityOk ? "PASS" : "FAIL",
    expectedDigestComparedToDeliveredBytes: expectedDigestProperty,
    outputDigestPreSettlementExpectation: outputDigestPreSettlement,
    outputDigestBoundInOriginalFulfillmentRecord: outputDigestBound,
    recoveryOriginalProof,
    paymentSettled: "NOT_CHECKED_OUT_OF_SCOPE",
    deliveryOccurred: "NOT_CHECKED_OUT_OF_SCOPE",
    agreementCompliance: "SEPARATE_PROPERTY_NOT_GRADED_HERE",
    semanticCorrectness: "SEPARATE_PROPERTY_NOT_GRADED_HERE",
  });

  const expectationCoverage = Object.freeze({
    required: Object.freeze([...requiredFields]),
    independentlyEstablished: Object.freeze([...independentlyEstablished]),
    notIndependentlyEstablished: Object.freeze([...notIndependentlyEstablished]),
    unavailable: Object.freeze([...unavailable]),
    sourceTiming: Object.freeze({ ...sourceTiming }),
  });

  const observed = Object.freeze({
    receiptId: isObject(receipt) && isNonEmptyString(receipt.receiptId) ? receipt.receiptId : null,
    producerId: isObject(receipt) && isNonEmptyString(receipt.producerId) ? receipt.producerId : null,
    artifactSha256: actualDigest,
    declaredArtifactSha256: declaredDigest,
    outputDigestSource: isObject(receipt) && isNonEmptyString(receipt.outputDigestSource)
      ? receipt.outputDigestSource
      : null,
  });

  return baseResult(status, { expectationCoverage, properties, observed });
}
