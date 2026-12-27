/**
 * Independent CoreGuard cross-check of the Prokura ACP #340 evidence_links
 * interop fixture pack (prokura-verify PR #41, commit e65da76).
 *
 * What this verifies on the pack's exact carried bytes:
 *   1. evidence.record_digest is SHA-256 over the carried record octets, and
 *      evidence.terms_digest is SHA-256 over the sealed terms octets;
 *   2. each nachweis/v1 receipt is a self-contained signed decision record:
 *      record hash (CG-PROFILE-NACHWEIS/2 recordHash), intent hash, Ed25519
 *      record signature over the raw 32-byte hash, agent signature over
 *      JCS(intent without agentSignature), and the export proof;
 *   3. the settled line (amount_minor, asset) matches the approved terms when
 *      an order exists, and a refused complete may carry a link with no order;
 *   4. the recomputed result equals the pack's own verify-*.json report.
 *
 * This module does not import or run prokura-verify. It is a second,
 * independent implementation over the same bytes.
 *
 * Scope note: the pack's receipts are single decision records (kind "pay",
 * refId null), not VAR/1 execution records. The VAR/1 receipt_id resolver
 * (resolveNachweisExport, section 8) expects an execution record and reports
 * UNEXPECTED_KIND + REF_MISSING on these files; that resolver is not the check
 * for a standalone decision receipt. This module verifies the record directly.
 *
 * Offline consistency only. No network, no clock, no gate decision, no
 * delivery, no settlement. VERIFIED != SAFE; PASS != SAFE.
 */
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalize } from "../../packages/canonical/index.js";
import { intentHash, recordHash, resolveNachweisExport } from "../../packages/agent-commerce/profiles/nachweis-v1.mjs";

export const PROKURA_INTEROP_SPEC = "CG-ACP-340-PROKURA-INTEROP/1";
export const PROKURA_INTEROP_BOUNDARY =
  "Independent offline cross-check over the carried fixture bytes; no network, no clock, no gate, no delivery, no settlement. VERIFIED != SAFE; PASS != SAFE.";

export const PROKURA_FIXTURE_DIR = "examples/acp-evidence-link/fixtures/prokura-acp-340-evidence-links";
export const PROKURA_UPSTREAM_COMMIT = "e65da76";
export const PROKURA_VECTOR_NAMES = Object.freeze([
  "allow-settled",
  "refused-complete",
  "reserialized-mismatch",
  "settled-amount-mismatch",
  "tampered-record-digest",
]);
export const PROKURA_RECEIPT_FILES = Object.freeze([
  "receipt-allow.json",
  "receipt-allow-compact.json",
  "receipt-allow-over-amount.json",
  "receipt-deny.json",
]);

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function base58Decode(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  let n = 0n;
  for (const ch of text) {
    const digit = BASE58.indexOf(ch);
    if (digit < 0) return null;
    n = n * 58n + BigInt(digit);
  }
  let hex = n === 0n ? "" : n.toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  let leadingZeros = 0;
  for (const ch of text) {
    if (ch !== "1") break;
    leadingZeros += 1;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(hex, "hex")]);
}

/** Decode an Ed25519 did:key into a Node KeyObject. Returns null on any other key type. */
export function didKeyEd25519(did) {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) return null;
  const raw = base58Decode(did.slice("did:key:z".length));
  if (!raw || raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return null;
  try {
    return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw.subarray(2)]), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

function bareDid(value) {
  return typeof value === "string" ? value.split("#")[0] : value;
}

/** SHA-256 over exact carried bytes, as sha256:<64 lowercase hex>. */
export function sha256Digest(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function ed25519Ok(key, messageBytes, signatureBase64) {
  if (!key || typeof signatureBase64 !== "string") return false;
  try {
    return edVerify(null, messageBytes, key, Buffer.from(signatureBase64, "base64"));
  } catch {
    return false;
  }
}

/** Parse a two-decimal decimal amount into integer minor units. */
export function parseMinorUnits(amount) {
  if (typeof amount !== "string") return null;
  const match = /^(0|[1-9]\d{0,15})\.(\d{2})$/.exec(amount.trim());
  if (!match) return null;
  return Number(match[1]) * 100 + Number(match[2]);
}

/**
 * Verify a self-contained signed nachweis/v1 decision export.
 * `input` may be a string, Buffer or Uint8Array of the exact carried octets.
 */
export function verifyNachweisDecisionExport(input, { pinnedServer = null } = {}) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input);
  const result = {
    spec: PROKURA_INTEROP_SPEC,
    ok: false,
    format: null,
    server: null,
    server_pinned: pinnedServer === null ? null : false,
    record_id: null,
    record_hash: null,
    record_hash_recomputed: null,
    intent_hash: null,
    intent_hash_recomputed: null,
    decision: null,
    amount: null,
    currency: null,
    payee: null,
    carried_digest: sha256Digest(bytes),
    checks: {
      record_hash: false,
      intent_hash: false,
      record_signature: false,
      agent_signature: false,
      agent_is_credential_subject: false,
      export_proof: false,
      proof_key_matches_server: false,
    },
    agent_signature_present: false,
    issues: [],
  };
  let doc;
  try {
    doc = JSON.parse(bytes.toString("utf8"));
  } catch {
    return { ...result, issues: ["EXPORT_JSON_INVALID"] };
  }
  if (!isObj(doc) || !Array.isArray(doc.records) || doc.records.length === 0) {
    return { ...result, issues: ["EXPORT_RECORDS_MISSING"] };
  }
  const serverKey = didKeyEd25519(doc.server);
  const pinnedOk = pinnedServer === null ? null : bareDid(doc.server) === bareDid(pinnedServer);
  const records = doc.records.filter(isObj);
  if (records.length !== doc.records.length) result.issues.push("RECORD_NOT_OBJECT");

  const checks = { ...result.checks };
  let allRecordsOk = records.length > 0;
  let agentSigSeen = false;
  for (const record of records) {
    const hashOk = recordHash(record) === record.hash;
    const intentOk = isObj(record.intent) && intentHash(record.intent) === record.intentHash;
    const sigOk = serverKey !== null && typeof record.signature === "string" && /^[0-9a-f]{64}$/.test(String(record.hash))
      && ed25519Ok(serverKey, Buffer.from(record.hash, "hex"), record.signature);
    let agentSigOk = false;
    let agentMatchesSubject = false;
    if (isObj(record.intent) && typeof record.intent.agentSignature === "string") {
      agentSigSeen = true;
      const agentId = record.intent.agentId ?? doc.credential?.credentialSubject?.id;
      const agentKey = didKeyEd25519(agentId);
      const { agentSignature, ...unsigned } = record.intent;
      agentSigOk = agentKey !== null && ed25519Ok(agentKey, Buffer.from(canonicalize(unsigned), "utf8"), agentSignature);
      agentMatchesSubject = typeof doc.credential?.credentialSubject?.id === "string"
        && agentId === doc.credential.credentialSubject.id;
    }
    checks.record_hash = checks.record_hash || hashOk;
    if (!hashOk) result.issues.push("RECORD_HASH_MISMATCH");
    checks.intent_hash = checks.intent_hash || intentOk;
    if (!intentOk) result.issues.push("INTENT_HASH_MISMATCH");
    checks.record_signature = checks.record_signature || sigOk;
    if (!sigOk) result.issues.push("RECORD_SIGNATURE_FAIL");
    checks.agent_signature = checks.agent_signature || agentSigOk;
    if (agentSigSeen && !agentSigOk) result.issues.push("AGENT_SIGNATURE_FAIL");
    checks.agent_is_credential_subject = checks.agent_is_credential_subject || agentMatchesSubject;
    if (!agentMatchesSubject) result.issues.push("AGENT_NOT_CREDENTIAL_SUBJECT");
    allRecordsOk = allRecordsOk && hashOk && intentOk && sigOk && (!agentSigSeen || agentSigOk);
    if (result.record_id === null) {
      result.record_id = record.id ?? null;
      result.record_hash = record.hash ?? null;
      const recomputed = recordHash(record);
      result.record_hash_recomputed = "sha256:" + recomputed;
      result.intent_hash = record.intentHash ?? null;
      result.intent_hash_recomputed = isObj(record.intent) ? intentHash(record.intent) : null;
      result.decision = record.decision ?? null;
      result.amount = record.amount ?? null;
      result.currency = record.currency ?? null;
      result.payee = record.payee?.value ?? null;
    }
  }

  let proofOk = false;
  let proofKeyOk = false;
  if (isObj(doc.proof) && typeof doc.proof.signature === "string" && serverKey !== null) {
    const { proof, ...body } = doc;
    proofOk = ed25519Ok(serverKey, Buffer.from(canonicalize(body), "utf8"), proof.signature);
    proofKeyOk = typeof proof.verificationMethod !== "string"
      || bareDid(proof.verificationMethod) === bareDid(doc.server);
  }
  checks.export_proof = proofOk;
  checks.proof_key_matches_server = proofKeyOk;
  if (!proofOk) result.issues.push("EXPORT_PROOF_FAIL");
  if (!proofKeyOk) result.issues.push("EXPORT_PROOF_KEY_MISMATCH");

  const ok = allRecordsOk && proofOk && proofKeyOk && (pinnedOk === null || pinnedOk === true);
  if (pinnedOk === false) result.issues.push("SERVER_KEY_NOT_PINNED");
  if (serverKey === null) result.issues.push("SERVER_KEY_UNSUPPORTED");
  return {
    ...result,
    ok,
    format: doc.format ?? null,
    server: doc.server ?? null,
    server_pinned: pinnedOk,
    agent_signature_present: agentSigSeen,
    checks,
  };
}

/**
 * Verify one evidence_links vector and compare with the pack's own report.
 */
export function verifyProkuraVector({ dir, name }) {
  const vectorPath = path.join(dir, `vector-${name}.json`);
  const reportPath = path.join(dir, `verify-${name}.json`);
  const vector = JSON.parse(fs.readFileSync(vectorPath, "utf8"));
  const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  const recordPath = path.join(dir, vector.record_file);
  const recordBytes = fs.readFileSync(recordPath);
  const termsBytes = fs.readFileSync(path.join(dir, "terms-sealed.json"));

  const carriedDigest = sha256Digest(recordBytes);
  const termsDigest = sha256Digest(termsBytes);
  const receipt = verifyNachweisDecisionExport(recordBytes, { pinnedServer: vector.server });
  const sessionEvidence = vector.checkout_session?.evidence ?? {};
  const order = vector.order_event ?? null;
  const orderEvidence = order?.evidence ?? {};
  const deals = [sessionEvidence.deal_id, orderEvidence.deal_id].filter((v) => typeof v === "string" && v.length > 0);
  const dealId = deals.length > 0 && deals.every((v) => v === deals[0]) ? "MATCH" : "MISMATCH";
  const recordDigest = sessionEvidence.record_digest === carriedDigest
    && (order === null || orderEvidence.record_digest === carriedDigest)
    ? "OK"
    : "FAIL";
  const link = recordDigest === "OK" && dealId === "MATCH" ? "MATCH" : "MISMATCH";
  const termsStatus = sessionEvidence.terms_digest === termsDigest ? "OK" : "FAIL";
  const approvedAmount = parseMinorUnits(vector.approved_terms?.amount);
  const settledAmount = parseMinorUnits(receipt.amount);
  const settledLine = order === null
    ? "NOT_CHECKED"
    : settledAmount !== null && approvedAmount !== null && settledAmount === approvedAmount
      && String(receipt.currency).toUpperCase() === String(vector.approved_terms?.currency).toUpperCase()
      ? "MATCH"
      : "MISMATCH";
  const orderStatus = order === null ? "ABSENT" : "PRESENT";
  const charged = vector.checkout_session?.complete?.charged === true;

  const computed = {
    format: vector.format,
    vector: vector.vector,
    ok: recordDigest === "OK" && termsStatus === "OK" && receipt.ok === true && dealId === "MATCH"
      && link === "MATCH" && settledLine !== "MISMATCH"
      && (orderStatus === "ABSENT" ? receipt.decision === "deny" && charged === false
        : receipt.decision === "allow" && charged === true),
    verdict: null,
    recordDigest,
    termsDigest: termsStatus,
    nachweis: receipt.ok ? "OK" : "FAIL",
    dealId,
    link,
    settledLine,
    order: orderStatus,
    decision: receipt.decision,
    charged,
  };
  computed.verdict = computed.ok ? "verified" : "not_verified";

  const comparedFields = ["ok", "verdict", "recordDigest", "termsDigest", "nachweis", "dealId", "link", "settledLine", "order", "decision", "charged"];
  const disagreements = [];
  for (const field of comparedFields) {
    if (report[field] !== undefined && report[field] !== computed[field]) {
      disagreements.push({ field, expected: report[field], computed: computed[field] });
    }
  }

  return {
    spec: PROKURA_INTEROP_SPEC,
    name,
    vector_file: `vector-${name}.json`,
    report_file: `verify-${name}.json`,
    matches_pack_report: disagreements.length === 0,
    disagreements,
    computed,
    measured: {
      record_file: vector.record_file,
      record_bytes: recordBytes.length,
      carried_record_digest: carriedDigest,
      carried_terms_digest: termsDigest,
      record_octets_match_file: vector.record_octets === recordBytes.toString("utf8"),
      terms_octets_match_file: vector.terms_octets === termsBytes.toString("utf8"),
      internal_record_hash: receipt.record_hash,
      internal_record_id: receipt.record_id,
      carried_equals_internal_hash: receipt.record_hash === carriedDigest,
      settled_amount_minor: settledAmount,
      approved_amount_minor: approvedAmount,
      receipt_ok: receipt.ok,
      receipt_checks: receipt.checks,
    },
    receipt_issues: receipt.issues,
    boundary: PROKURA_INTEROP_BOUNDARY,
  };
}

/** Verify the pack's standalone receipt reports (verify-receipt-*.json). */
export function verifyProkuraReceipts({ dir }) {
  const reportFiles = fs.readdirSync(dir).filter((f) => f.startsWith("verify-receipt-") && f.endsWith(".json")).sort();
  return reportFiles.map((reportFile) => {
    const receiptFile = reportFile.replace(/^verify-/, "");
    const bytes = fs.readFileSync(path.join(dir, receiptFile));
    const report = JSON.parse(fs.readFileSync(path.join(dir, reportFile), "utf8"));
    const receipt = verifyNachweisDecisionExport(bytes);
    const recordReport = Array.isArray(report.records) && report.records.length === 1 ? report.records[0] : null;
    const computed = {
      ok: receipt.ok,
      verdict: receipt.ok ? "verified" : "not_verified",
      hash: receipt.checks.record_hash ? "OK" : "FAIL",
      signature: receipt.checks.record_signature ? "OK" : "FAIL",
      intentHash: receipt.checks.intent_hash ? "OK" : "FAIL",
      agentSignature: receipt.checks.agent_signature ? "OK" : "FAIL",
      agentIsCredentialSubject: receipt.checks.agent_is_credential_subject ? "OK" : "FAIL",
      exportProof: receipt.checks.export_proof ? "OK" : "FAIL",
    };
    const disagreements = [];
    if (report.ok !== computed.ok) disagreements.push({ field: "ok", expected: report.ok, computed: computed.ok });
    if (report.verdict !== computed.verdict) disagreements.push({ field: "verdict", expected: report.verdict, computed: computed.verdict });
    if (report.exportProof !== undefined && report.exportProof !== computed.exportProof) {
      disagreements.push({ field: "exportProof", expected: report.exportProof, computed: computed.exportProof });
    }
    if (recordReport) {
      for (const field of ["hash", "signature", "intentHash", "agentSignature", "agentIsCredentialSubject"]) {
        if (recordReport[field] !== computed[field]) {
          disagreements.push({ field: `records[0].${field}`, expected: recordReport[field], computed: computed[field] });
        }
      }
    }
    return {
      spec: PROKURA_INTEROP_SPEC,
      report_file: reportFile,
      receipt_file: receiptFile,
      matches_pack_report: disagreements.length === 0,
      disagreements,
      computed,
      measured: {
        carried_digest: receipt.carried_digest,
        internal_record_hash: receipt.record_hash,
        internal_record_id: receipt.record_id,
        decision: receipt.decision,
        amount: receipt.amount,
        currency: receipt.currency,
        record_signature_ok: receipt.checks.record_signature,
        agent_signature_ok: receipt.checks.agent_signature,
        export_proof_ok: receipt.checks.export_proof,
      },
      receipt_issues: receipt.issues,
    };
  });
}

/** Confirm every vendored fixture still matches SOURCE.json's per-file SHA-256. */
export function verifyFixtureSourcePin({ dir }) {
  const source = JSON.parse(fs.readFileSync(path.join(dir, "SOURCE.json"), "utf8"));
  const mismatches = [];
  for (const [file, expected] of Object.entries(source.files)) {
    const actual = sha256Digest(fs.readFileSync(path.join(dir, file)));
    if (actual !== expected) mismatches.push({ file, expected, actual });
  }
  return {
    commit: source.commit,
    upstream: source.upstream,
    files_pinned: Object.keys(source.files).length,
    ok: mismatches.length === 0 && source.commit === PROKURA_UPSTREAM_COMMIT,
    mismatches,
  };
}

/**
 * Run the whole cross-check. The VAR/1 receipt_id resolver probe is reported
 * beside the results so the scope difference is explicit, not hidden.
 */
export function verifyProkuraPack({ dir = PROKURA_FIXTURE_DIR } = {}) {
  const vectors = PROKURA_VECTOR_NAMES.map((name) => verifyProkuraVector({ dir, name }));
  const receipts = verifyProkuraReceipts({ dir });
  const sourcePin = verifyFixtureSourcePin({ dir });
  const sampleDoc = JSON.parse(fs.readFileSync(path.join(dir, "receipt-allow.json"), "utf8"));
  const sampleHash = sampleDoc.records[0].hash;
  const var1Resolver = resolveNachweisExport(sampleDoc, sampleHash);
  const resolverScope = {
    applies_to_pack: var1Resolver.ok === true,
    reason:
      "Pack receipts are self-contained decision records (kind pay, refId null). The VAR/1 receipt_id resolver expects an execution record with a refId decision chain, so it reports UNEXPECTED_KIND + REF_MISSING here. evidence.record_digest does not depend on that resolver.",
    observed_codes: var1Resolver.codes,
  };
  const disagreements = [
    ...vectors.flatMap((v) => v.disagreements.map((d) => ({ scope: `vector:${v.name}`, ...d }))),
    ...receipts.flatMap((r) => r.disagreements.map((d) => ({ scope: `receipt:${r.receipt_file}`, ...d }))),
    ...sourcePin.mismatches.map((m) => ({ scope: `fixture:${m.file}`, ...m })),
  ];
  return {
    spec: PROKURA_INTEROP_SPEC,
    upstream_commit: PROKURA_UPSTREAM_COMMIT,
    boundary: PROKURA_INTEROP_BOUNDARY,
    source_pin: sourcePin,
    vectors,
    receipts,
    resolver_scope: resolverScope,
    disagreements,
    all_match: disagreements.length === 0 && vectors.length === PROKURA_VECTOR_NAMES.length && receipts.length === PROKURA_RECEIPT_FILES.length,
  };
}

export default verifyProkuraPack;
