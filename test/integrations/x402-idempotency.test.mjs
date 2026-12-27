import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  IDEMPOTENCY_SPEC, IDEMPOTENCY_BOUNDARY, createMemoryStore,
  createPurchaseGate, createFacilitatorDedup, intentDigestOf,
  classifyIdempotencyKey, httpStatusFor, HTTP_STATUS_MAP,
  NONCE_DERIVATION_SPEC, paymentRequirementsDigestOf, derivePurchaseNonce, classifyUnknownExit,
  REQUIREMENTS_DIGEST_SPEC, REQUIREMENTS_CANONICALIZATION, BINDING_REQUIREMENT_FIELDS, PRESENTATION_REQUIREMENT_FIELDS,
  classifyRequirementsFields, paymentRequirementsDigestInfo, requirementsConflictOf,
  SECRET_LEDGER_SPEC, classifySecretLifecycle,
} from "../../packages/x402/idempotency.mjs";

const SOURCE = fileURLToPath(new URL("../../packages/x402/idempotency.mjs", import.meta.url));
const digest = (amount) => intentDigestOf({ resource: "/v1/verify", amountCents: amount });
const ctx = { token: "ok" };

function gate(opts = {}) {
  let now = 1_000;
  const g = createPurchaseGate({
    authenticate: (c) => (c && c.token === "ok" ? { owner: "buyer-A" } : null),
    clock: () => now,
    maxTimeoutSeconds: 60,
    reservationTtlSeconds: 90,
    ...opts,
  });
  return { g, tick: (seconds) => { now += seconds; } };
}

test("CG-X402-IDEM/1 keeps its spec id and its VERIFIED ≠ SAFE boundary", () => {
  assert.equal(IDEMPOTENCY_SPEC, "CG-X402-IDEM/1");
  assert.match(IDEMPOTENCY_BOUNDARY, /VERIFIED ≠ SAFE/);
  assert.match(IDEMPOTENCY_BOUNDARY, /no network/);
  assert.match(IDEMPOTENCY_BOUNDARY, /no signing/);
  const source = readFileSync(SOURCE, "utf8");
  assert.doesNotMatch(source, /\bfetch\s*\(/);
  assert.doesNotMatch(source, /\bhttps?\.request\s*\(/);
});

test("one purchase under a shared authenticated owner yields one reservation and pending duplicates", () => {
  const { g } = gate();
  const d = digest(500);
  const first = g.reserve({ ctx, purchaseId: "purchase-0001", intentDigest: d });
  assert.equal(first.code, "RESERVED");
  assert.equal(first.artifact, null);
  const codes = [];
  for (let i = 0; i < 7; i += 1) {
    const slot = g.reserve({ ctx, purchaseId: "purchase-0001", intentDigest: d });
    codes.push(slot.code);
    assert.equal(slot.artifact, null);
    assert.equal(slot.replay, true);
  }
  assert.deepEqual(codes, Array(7).fill("PENDING"));
});

test("a duplicate landing before the artifact exists waits; after signing it gets the original back", () => {
  const { g } = gate();
  const d = digest(500);
  g.reserve({ ctx, purchaseId: "purchase-0002", intentDigest: d });
  assert.equal(g.reserve({ ctx, purchaseId: "purchase-0002", intentDigest: d }).code, "PENDING");
  const attached = g.attachArtifact({ ctx, purchaseId: "purchase-0002", intentDigest: d, artifact: { id: "artifact-7" } });
  assert.equal(attached.code, "SIGNED");
  const replay = g.reserve({ ctx, purchaseId: "purchase-0002", intentDigest: d });
  assert.equal(replay.code, "REPLAY");
  assert.equal(replay.replay, true);
  assert.equal(replay.artifact.id, "artifact-7");
  assert.equal(g.attachArtifact({ ctx, purchaseId: "purchase-0002", intentDigest: d, artifact: { id: "artifact-8" } }).code, "ARTIFACT_ALREADY_ATTACHED");
});

test("owner identity comes from authentication only, never from a caller-asserted field", () => {
  const { g } = gate();
  const d = digest(500);
  const asserted = { token: "ok", owner: "someone-else" };
  assert.equal(g.reserve({ ctx: asserted, purchaseId: "purchase-0003", intentDigest: d }).code, "RESERVED");
  assert.equal(g.reserve({ ctx: { owner: "buyer-A" }, purchaseId: "purchase-0003", intentDigest: d }).code, "UNAUTHENTICATED");
  assert.equal(g.reserve({ ctx: asserted, purchaseId: "purchase-0004", intentDigest: d }).code, "RESERVED");
});

test("same owner plus a changed intent is an explicit mismatch carrying both digests and no artifact", () => {
  const { g } = gate();
  const d = digest(500);
  g.reserve({ ctx, purchaseId: "purchase-0005", intentDigest: d });
  g.attachArtifact({ ctx, purchaseId: "purchase-0005", intentDigest: d, artifact: { id: "artifact-1" } });
  const changed = g.reserve({ ctx, purchaseId: "purchase-0005", intentDigest: digest(501) });
  assert.equal(changed.code, "INTENT_MISMATCH");
  assert.equal(changed.storedIntentDigest, d);
  assert.equal(changed.incomingIntentDigest, digest(501));
  assert.equal(changed.artifact, null);
});

test("different authenticated owners with the same purchase id are different purchases", () => {
  const store = createMemoryStore();
  const g = createPurchaseGate({
    store,
    authenticate: (c) => (c && c.owner ? { owner: c.owner } : null),
    clock: () => 1_000,
    maxTimeoutSeconds: 60,
    reservationTtlSeconds: 90,
  });
  const d = digest(500);
  const a = g.reserve({ ctx: { owner: "tenant-A" }, purchaseId: "purchase-0006", intentDigest: d });
  const b = g.reserve({ ctx: { owner: "tenant-B" }, purchaseId: "purchase-0006", intentDigest: d });
  assert.equal(a.code, "RESERVED");
  assert.equal(b.code, "RESERVED");
  assert.equal(store.size(), 2);
  g.attachArtifact({ ctx: { owner: "tenant-A" }, purchaseId: "purchase-0006", intentDigest: d, artifact: { id: "artifact-A" } });
  const aReplay = g.reserve({ ctx: { owner: "tenant-A" }, purchaseId: "purchase-0006", intentDigest: d });
  const bPending = g.reserve({ ctx: { owner: "tenant-B" }, purchaseId: "purchase-0006", intentDigest: d });
  assert.equal(aReplay.artifact.id, "artifact-A");
  assert.equal(bPending.artifact, null);
});

test("an unscoped store cannot turn the owner gate into a cross-tenant oracle", () => {
  const rows = new Map();
  const purchaseOnlyStore = {
    insertIfAbsent(key, makeRow) {
      const purchaseId = key.split("\u0000")[1];
      if (rows.has(purchaseId)) return { inserted: false, row: rows.get(purchaseId) };
      const row = makeRow();
      rows.set(purchaseId, row);
      return { inserted: true, row };
    },
    get(key) {
      return rows.get(key.split("\u0000")[1]) ?? null;
    },
  };
  const g = createPurchaseGate({
    store: purchaseOnlyStore,
    authenticate: (c) => (c && c.owner ? { owner: c.owner } : null),
    clock: () => 1_000,
    maxTimeoutSeconds: 60,
    reservationTtlSeconds: 90,
  });
  const d = digest(500);
  g.reserve({ ctx: { owner: "tenant-A" }, purchaseId: "purchase-0007", intentDigest: d });
  g.attachArtifact({ ctx: { owner: "tenant-A" }, purchaseId: "purchase-0007", intentDigest: d, artifact: { id: "secret-artifact" } });
  const conflict = g.reserve({ ctx: { owner: "tenant-B" }, purchaseId: "purchase-0007", intentDigest: d });
  assert.equal(conflict.code, "OWNER_CONFLICT");
  assert.equal(conflict.artifact, null);
  assert.equal(conflict.state, null);
  assert.equal(conflict.storedIntentDigest, undefined);
  assert.equal(conflict.incomingIntentDigest, undefined);
});

test("reservation TTL cannot be shorter than the scheme timeout", () => {
  assert.throws(() => gate({ maxTimeoutSeconds: 120, reservationTtlSeconds: 60 }), /reservationTtlSeconds must be >= maxTimeoutSeconds/);
  assert.throws(() => gate({ artifactRetentionSeconds: 50, maxTimeoutSeconds: 60, reservationTtlSeconds: 90 }), /artifactRetentionSeconds must be >= reservationTtlSeconds/);
});

test("artifact retention outlives the reservation so a late duplicate does not re-sign", () => {
  const { g, tick } = gate({ maxTimeoutSeconds: 10, reservationTtlSeconds: 10, artifactRetentionSeconds: 30 });
  const d = digest(500);
  g.reserve({ ctx, purchaseId: "purchase-0008", intentDigest: d });
  g.attachArtifact({ ctx, purchaseId: "purchase-0008", intentDigest: d, artifact: { id: "artifact-9" } });
  tick(15);
  const late = g.reserve({ ctx, purchaseId: "purchase-0008", intentDigest: d });
  assert.equal(late.code, "REPLAY");
  assert.equal(late.artifact.id, "artifact-9");
  tick(16);
  const expired = g.reserve({ ctx, purchaseId: "purchase-0008", intentDigest: d });
  assert.equal(expired.code, "EXPIRED");
  assert.equal(expired.artifact, null);

  const fresh = gate({ maxTimeoutSeconds: 10, reservationTtlSeconds: 10, artifactRetentionSeconds: 30 });
  fresh.g.reserve({ ctx, purchaseId: "purchase-0008b", intentDigest: d });
  fresh.tick(11);
  assert.equal(fresh.g.attachArtifact({ ctx, purchaseId: "purchase-0008b", intentDigest: d, artifact: { id: "late" } }).code, "RESERVATION_EXPIRED");
});

test("a lapsed reservation stops saying PENDING: read and write agree the window is closed", () => {
  const { g, tick } = gate({ maxTimeoutSeconds: 10, reservationTtlSeconds: 10, artifactRetentionSeconds: 30 });
  const d = digest(500);
  const first = g.reserve({ ctx, purchaseId: "purchase-0008c", intentDigest: d });
  assert.equal(first.code, "RESERVED");

  tick(11); // past expiresAt, still inside artifact retention
  const lapsed = g.reserve({ ctx, purchaseId: "purchase-0008c", intentDigest: d });
  assert.equal(lapsed.code, "RESERVATION_LAPSED");
  assert.equal(lapsed.replay, false);
  assert.equal(lapsed.artifact, null);
  assert.equal(lapsed.state, "RESERVED");
  assert.equal(lapsed.expiresAt, first.expiresAt);
  assert.match(lapsed.detail, /new purchase id/);

  const attach = g.attachArtifact({ ctx, purchaseId: "purchase-0008c", intentDigest: d, artifact: { id: "too-late" } });
  assert.equal(attach.code, "RESERVATION_EXPIRED");
});

test("a settled purchase replays the original receipt, not a fresh signing permission", () => {
  const { g } = gate();
  const d = digest(500);
  g.reserve({ ctx, purchaseId: "purchase-0009", intentDigest: d });
  g.attachArtifact({ ctx, purchaseId: "purchase-0009", intentDigest: d, artifact: { id: "artifact-10" } });
  const settled = g.markSettled({ ctx, purchaseId: "purchase-0009", intentDigest: d, receipt: { id: "receipt-1", outcome: "OBSERVED" } });
  assert.equal(settled.code, "SETTLED");
  const replay = g.reserve({ ctx, purchaseId: "purchase-0009", intentDigest: d });
  assert.equal(replay.code, "RECEIPT_REPLAY");
  assert.equal(replay.receipt.id, "receipt-1");
  assert.equal(replay.artifact.id, "artifact-10");
});

test("facilitator dedup replays by payload digest but never across unverified payers", () => {
  let now = 500;
  const dedup = createFacilitatorDedup({ clock: () => now, ttlSeconds: 100 });
  const d = intentDigestOf({ payload: "signed-authorization" });
  assert.equal(dedup.claim({ payloadDigest: d, payerVerified: "", result: { settlement: "r1" } }).code, "PAYER_NOT_VERIFIED");
  const first = dedup.claim({ payloadDigest: d, payerVerified: "payer-A", result: { settlement: "r1" } });
  assert.equal(first.code, "ACCEPTED");
  const replay = dedup.claim({ payloadDigest: d, payerVerified: "payer-A" });
  assert.equal(replay.code, "REPLAY");
  assert.equal(replay.result.settlement, "r1");
  const cross = dedup.claim({ payloadDigest: d, payerVerified: "payer-B" });
  assert.equal(cross.code, "PAYER_CONFLICT");
  assert.equal(cross.result, null);
  now += 101;
  assert.equal(dedup.claim({ payloadDigest: d, payerVerified: "payer-A" }).code, "EXPIRED");
});

test("distinct purchase ids over an identical quote stay independent", () => {
  const { g } = gate();
  const d = digest(500);
  const a = g.reserve({ ctx, purchaseId: "purchase-0010", intentDigest: d });
  const b = g.reserve({ ctx, purchaseId: "purchase-0011", intentDigest: d });
  assert.equal(a.code, "RESERVED");
  assert.equal(b.code, "RESERVED");
});

test("intent identity: the same purchase id waits; a new purchase id over the same intent is a separate purchase", () => {
  const store = createMemoryStore();
  const { g } = gate({ store });
  const d = digest(500);
  const first = g.reserve({ ctx, purchaseId: "purchase-identity-1", intentDigest: d });
  const sameWhileUnresolved = g.reserve({ ctx, purchaseId: "purchase-identity-1", intentDigest: d });
  const freshId = g.reserve({ ctx, purchaseId: "purchase-identity-2", intentDigest: d });
  assert.equal(first.code, "RESERVED");
  assert.equal(sameWhileUnresolved.code, "PENDING");
  assert.equal(sameWhileUnresolved.replay, true);
  assert.equal(freshId.code, "RESERVED");
  assert.equal(freshId.purchaseId, "purchase-identity-2");
  assert.equal(store.size(), 2);
});

test("retention expiry: the same purchase id expires; a fresh purchase id over the same intent reserves independently", () => {
  const store = createMemoryStore();
  const { g, tick } = gate({ store, maxTimeoutSeconds: 10, reservationTtlSeconds: 10, artifactRetentionSeconds: 30 });
  const d = digest(500);
  assert.equal(g.reserve({ ctx, purchaseId: "purchase-retain-1", intentDigest: d }).code, "RESERVED");
  assert.equal(g.attachArtifact({ ctx, purchaseId: "purchase-retain-1", intentDigest: d, artifact: { id: "artifact-retain" } }).code, "SIGNED");
  tick(15);
  assert.equal(g.reserve({ ctx, purchaseId: "purchase-retain-1", intentDigest: d }).code, "REPLAY");
  tick(16);
  const expired = g.reserve({ ctx, purchaseId: "purchase-retain-1", intentDigest: d });
  assert.equal(expired.code, "EXPIRED");
  assert.equal(expired.artifact, null);
  const fresh = g.reserve({ ctx, purchaseId: "purchase-retain-2", intentDigest: d });
  assert.equal(fresh.code, "RESERVED");
  assert.equal(fresh.purchaseId, "purchase-retain-2");
  assert.equal(store.size(), 2);
});

test("competing terminal writes: a stale competing write gets RECEIPT_CONFLICT or ARTIFACT_ALREADY_ATTACHED, never a silent overwrite", () => {
  const base = createMemoryStore();
  let stale = null;
  const racingStore = {
    insertIfAbsent: (key, makeRow) => base.insertIfAbsent(key, makeRow),
    get: (key) => (stale ? structuredClone(stale) : base.get(key)),
    compareAndSet: (key, expectedState, nextRow) => base.compareAndSet(key, expectedState, nextRow),
    size: () => base.size(),
  };
  const { g: baseGate } = gate({ store: base });
  const { g: racingGate } = gate({ store: racingStore });
  const d = digest(500);

  const key = "buyer-A\u0000purchase-race-settle";
  assert.equal(baseGate.reserve({ ctx, purchaseId: "purchase-race-settle", intentDigest: d }).code, "RESERVED");
  assert.equal(baseGate.attachArtifact({ ctx, purchaseId: "purchase-race-settle", intentDigest: d, artifact: { id: "artifact-race" } }).code, "SIGNED");
  stale = structuredClone(base.get(key));
  assert.equal(baseGate.markSettled({ ctx, purchaseId: "purchase-race-settle", intentDigest: d, receipt: { id: "receipt-A", outcome: "OBSERVED" } }).code, "SETTLED");
  const conflict = racingGate.markSettled({ ctx, purchaseId: "purchase-race-settle", intentDigest: d, receipt: { id: "receipt-B", outcome: "OBSERVED" } });
  assert.equal(conflict.code, "RECEIPT_CONFLICT");
  assert.equal(conflict.receipt, null);
  assert.equal(conflict.storedReceipt.id, "receipt-A");
  const same = racingGate.markSettled({ ctx, purchaseId: "purchase-race-settle", intentDigest: d, receipt: { id: "receipt-A", outcome: "OBSERVED" } });
  assert.equal(same.code, "SETTLED");
  assert.equal(same.receipt.id, "receipt-A");
  assert.equal(base.get(key).receipt.id, "receipt-A");

  const attachKey = "buyer-A\u0000purchase-race-attach";
  assert.equal(baseGate.reserve({ ctx, purchaseId: "purchase-race-attach", intentDigest: d }).code, "RESERVED");
  stale = structuredClone(base.get(attachKey));
  assert.equal(baseGate.attachArtifact({ ctx, purchaseId: "purchase-race-attach", intentDigest: d, artifact: { id: "artifact-A" } }).code, "SIGNED");
  const attachConflict = racingGate.attachArtifact({ ctx, purchaseId: "purchase-race-attach", intentDigest: d, artifact: { id: "artifact-B" } });
  assert.equal(attachConflict.code, "ARTIFACT_ALREADY_ATTACHED");
  assert.equal(base.get(attachKey).artifact.id, "artifact-A");
});

test("malformed identifier is its own named answer, never absent", () => {
  const missing = classifyIdempotencyKey(undefined);
  assert.equal(missing.code, "absent");
  assert.equal(missing.present, false);

  const short = classifyIdempotencyKey("short");
  assert.equal(short.code, "malformed_identifier");
  assert.equal(short.present, true);
  assert.equal(short.key, null);

  const badChars = classifyIdempotencyKey("not a valid key at all!!");
  assert.equal(badChars.code, "malformed_identifier");

  const tooLong = classifyIdempotencyKey("a".repeat(129));
  assert.equal(tooLong.code, "malformed_identifier");

  const valid = classifyIdempotencyKey("a".repeat(16));
  assert.equal(valid.code, "ok");
  assert.equal(valid.key, "a".repeat(16));

  assert.deepEqual({ ...httpStatusFor("MALFORMED_IDENTIFIER") }, { status: 400, code: "malformed_identifier" });
});

test("CG-X402-IDEM/1 codes map to 200/409/503 settlement_unknown and never 402", () => {
  assert.deepEqual({ ...httpStatusFor("REPLAY") }, { status: 200, code: "replay" });
  assert.deepEqual({ ...httpStatusFor("RECEIPT_REPLAY") }, { status: 200, code: "replay" });
  assert.deepEqual({ ...httpStatusFor("INTENT_MISMATCH") }, { status: 409, code: "intent_mismatch" });
  assert.deepEqual({ ...httpStatusFor("PENDING") }, { status: 503, code: "settlement_pending", retryAfterSeconds: 1 });
  assert.deepEqual({ ...httpStatusFor("UNKNOWN_RECONCILE_REQUIRED") }, { status: 503, code: "settlement_unknown" });
  assert.deepEqual({ ...httpStatusFor("MALFORMED_IDENTIFIER") }, { status: 400, code: "malformed_identifier" });
  assert.deepEqual({ ...httpStatusFor("RECEIPT_CONFLICT") }, { status: 409, code: "receipt_conflict" });
  for (const [code, response] of Object.entries(HTTP_STATUS_MAP)) {
    assert.notEqual(response.status, 402, `${code} must never answer a fresh 402 after a settle attempt`);
  }
  assert.throws(() => httpStatusFor("NOT_A_CODE"), /unknown CG-X402-IDEM\/1 code/);
});

test("CG-X402-NONCE/1: deterministic nonce is HMAC-bound and terms-sensitive", () => {
  assert.equal(NONCE_DERIVATION_SPEC, "CG-X402-NONCE/1");
  const secret = "client-held-secret-at-least-32-chars-long";
  const purchaseId = "purchase-0001";
  const intent = intentDigestOf({ resource: "/v1/verify", amountCents: 500 });
  const reqA = paymentRequirementsDigestOf({ payTo: "0xAAA", asset: "USDC", network: "base", scheme: "exact", amount: "500" });
  const reqB = paymentRequirementsDigestOf({ payTo: "0xBBB", asset: "USDC", network: "base", scheme: "exact", amount: "500" });
  const a1 = derivePurchaseNonce({ clientSecret: secret, purchaseId, intentDigest: intent, requirementsDigest: reqA });
  const a2 = derivePurchaseNonce({ clientSecret: secret, purchaseId, intentDigest: intent, requirementsDigest: reqA });
  const b = derivePurchaseNonce({ clientSecret: secret, purchaseId, intentDigest: intent, requirementsDigest: reqB });
  assert.match(a1, /^0x[0-9a-f]{64}$/);
  assert.equal(a1, a2);
  assert.notEqual(a1, b);
  assert.throws(() => derivePurchaseNonce({ clientSecret: "short", purchaseId, intentDigest: intent, requirementsDigest: reqA }), /at least 32/);
});

test("changed requirements are a conflict, not a fresh signing opportunity", () => {
  const { g } = gate();
  const reqA = paymentRequirementsDigestOf({ payTo: "0xAAA", asset: "USDC", network: "base", scheme: "exact", amount: "500" });
  const reqB = paymentRequirementsDigestOf({ payTo: "0xBBB", asset: "USDC", network: "base", scheme: "exact", amount: "500" });
  assert.equal(g.reserve({ ctx, purchaseId: "purchase-terms", intentDigest: reqA }).code, "RESERVED");
  const conflict = g.reserve({ ctx, purchaseId: "purchase-terms", intentDigest: reqB });
  assert.equal(conflict.code, "INTENT_MISMATCH");
  assert.equal(conflict.storedIntentDigest, reqA);
  assert.equal(conflict.incomingIntentDigest, reqB);
  assert.equal(httpStatusFor("INTENT_MISMATCH").status, 409);
});

test("unknown exits only on known nonce status, never on expiry alone", () => {
  const coverage = { fromSeconds: 900, throughSeconds: 2000 };
  const base = { nowSeconds: 2000, validUntilSeconds: 1000, nonceStatusKnown: true, readCoverage: coverage };
  assert.equal(classifyUnknownExit({ ...base, nonceConsumed: true, settlementEvidence: "not_settled" }).code, "EVIDENCE_CONFLICT");
  assert.equal(classifyUnknownExit({ ...base, nonceConsumed: true, settlementEvidence: "settled" }).code, "SETTLED_CONFIRMED");
  assert.equal(classifyUnknownExit({ ...base, nowSeconds: 999, nonceConsumed: false }).code, "HOLD_UNKNOWN");
  assert.equal(classifyUnknownExit({ ...base, nonceConsumed: null }).code, "HOLD_UNKNOWN");
  const unpaid = classifyUnknownExit({ ...base, nonceConsumed: false });
  assert.equal(unpaid.code, "NOT_PAID_PROVEN");
  assert.equal(unpaid.resignPermitted, true);
  assert.deepEqual({ ...unpaid.readCoverage }, coverage);
});

const baseRequirements = { payTo: "0xAAA", asset: "USDC", network: "base", scheme: "exact", amount: "500" };

test("January grading row: term-drift-conflict names the field class and never re-signs", () => {
  assert.equal(REQUIREMENTS_DIGEST_SPEC, "CG-X402-REQ-DIGEST/1");
  assert.match(REQUIREMENTS_CANONICALIZATION, /binding \+ unknown/);
  const { g } = gate();
  const stored = paymentRequirementsDigestInfo({ ...baseRequirements, description: "verify" });
  const incoming = paymentRequirementsDigestInfo({ ...baseRequirements, payTo: "0xBBB", description: "verify" });
  const first = g.reserve({ ctx, purchaseId: "purchase-drift", intentDigest: stored.digest, requirementClassDigests: stored.classDigests });
  assert.equal(first.code, "RESERVED");
  g.attachArtifact({ ctx, purchaseId: "purchase-drift", intentDigest: stored.digest, artifact: { id: "artifact-held" } });
  const conflict = g.reserve({ ctx, purchaseId: "purchase-drift", intentDigest: incoming.digest, requirementClassDigests: incoming.classDigests });
  assert.equal(conflict.code, "INTENT_MISMATCH");
  assert.equal(conflict.storedIntentDigest, stored.digest);
  assert.equal(conflict.incomingIntentDigest, incoming.digest);
  assert.equal(conflict.fieldClass, "binding");
  assert.deepEqual([...conflict.differingClasses], ["binding"]);
  assert.equal(conflict.artifact, null);
  const diff = requirementsConflictOf(baseRequirements, { ...baseRequirements, amount: "900" });
  assert.equal(diff.code, "INTENT_MISMATCH");
  assert.equal(diff.fieldClass, "binding");
});

test("January grading row: volatile presentation field changes do not conflict a true retry", () => {
  const { g } = gate();
  const a = paymentRequirementsDigestInfo({ ...baseRequirements, description: "old description", display: "A", echo: "one" });
  const b = paymentRequirementsDigestInfo({ ...baseRequirements, description: "new description", display: "B", echo: "two" });
  assert.equal(a.digest, b.digest);
  assert.deepEqual([...a.presentationFields], ["description", "display", "echo"]);
  assert.equal(requirementsConflictOf({ ...baseRequirements, description: "old" }, { ...baseRequirements, description: "new" }).code, "SAME_TERMS");
  assert.equal(g.reserve({ ctx, purchaseId: "purchase-volatile", intentDigest: a.digest, requirementClassDigests: a.classDigests }).code, "RESERVED");
  g.attachArtifact({ ctx, purchaseId: "purchase-volatile", intentDigest: a.digest, artifact: { id: "artifact-volatile" } });
  const retry = g.reserve({ ctx, purchaseId: "purchase-volatile", intentDigest: b.digest, requirementClassDigests: b.classDigests });
  assert.equal(retry.code, "REPLAY");
  assert.equal(retry.artifact.id, "artifact-volatile");
  assert.equal(retry.fieldClass, undefined);
});

test("January grading row: unknown requirements field fails closed as binding until classified", () => {
  const { g } = gate();
  const base = paymentRequirementsDigestInfo(baseRequirements);
  const novel = paymentRequirementsDigestInfo({ ...baseRequirements, settlementRouter: "0xROUTER" });
  assert.equal(BINDING_REQUIREMENT_FIELDS.includes("settlementRouter"), false);
  assert.equal(PRESENTATION_REQUIREMENT_FIELDS.includes("settlementRouter"), false);
  assert.deepEqual([...novel.unknownFields], ["settlementRouter"]);
  assert.equal(novel.unknownFieldsBound, true);
  assert.deepEqual([...classifyRequirementsFields({ ...baseRequirements, settlementRouter: "0xROUTER" }).unknown], ["settlementRouter"]);
  assert.notEqual(base.digest, novel.digest);
  const diff = requirementsConflictOf(baseRequirements, { ...baseRequirements, settlementRouter: "0xROUTER" });
  assert.equal(diff.code, "INTENT_MISMATCH");
  assert.equal(diff.fieldClass, "unknown");
  assert.deepEqual([...diff.differingClasses], ["unknown"]);
  const { g: g2 } = gate();
  assert.equal(g2.reserve({ ctx, purchaseId: "purchase-novel", intentDigest: base.digest, requirementClassDigests: base.classDigests }).code, "RESERVED");
  const conflict = g2.reserve({ ctx, purchaseId: "purchase-novel", intentDigest: novel.digest, requirementClassDigests: novel.classDigests });
  assert.equal(conflict.code, "INTENT_MISMATCH");
  assert.equal(conflict.fieldClass, "unknown");
  assert.equal(conflict.artifact, null);
});

test("January grading row: secret rotation carries the ledger; secret loss on an unresolved purchase holds and never re-signs", () => {
  assert.equal(SECRET_LEDGER_SPEC, "CG-X402-SECRET-LEDGER/1");
  const rotated = classifySecretLifecycle({ event: "rotated", ledgerState: "SIGNED", ledgerCarried: true });
  assert.equal(rotated.code, "SECRET_ROTATED_LEDGER_CARRIED");
  assert.equal(rotated.ledgerCarried, true);
  assert.equal(rotated.replayHeldAuthorization, true);
  assert.equal(rotated.resignPermitted, false);
  assert.equal(rotated.reopened, false);
  assert.equal(classifySecretLifecycle({ event: "rotated", ledgerState: "RESERVED", ledgerCarried: true }).action, "hold_and_check");
  assert.equal(classifySecretLifecycle({ event: "rotated", ledgerState: "UNKNOWN", ledgerCarried: true }).resignPermitted, false);
  assert.equal(classifySecretLifecycle({ event: "rotated", ledgerState: "NONE", ledgerCarried: true }).resignPermitted, true);
  assert.equal(classifySecretLifecycle({ event: "rotated", ledgerState: "SIGNED", ledgerCarried: false }).code, "SECRET_ROTATION_LEDGER_LOST");
  for (const ledgerState of ["RESERVED", "SIGNED", "UNKNOWN"]) {
    const lost = classifySecretLifecycle({ event: "lost", ledgerState });
    assert.equal(lost.code, "SECRET_LOST_HOLD_AND_CHECK");
    assert.equal(lost.resignPermitted, false);
    assert.equal(lost.reopened, false);
    assert.equal(lost.action, "hold_and_check");
  }
  assert.equal(classifySecretLifecycle({ event: "lost", ledgerState: "SETTLED" }).code, "SECRET_LOST_RECEIPT_REPLAY");
  assert.equal(classifySecretLifecycle({ event: "lost", ledgerState: "NONE" }).code, "SECRET_LOST_NO_OPEN_PURCHASE");
});

test("January grading row: unknown clears only on a read whose coverage extends past the validity window", () => {
  const base = { nowSeconds: 2000, validUntilSeconds: 1000, nonceStatusKnown: true, nonceConsumed: false };
  const missing = classifyUnknownExit(base);
  assert.equal(missing.code, "HOLD_UNKNOWN");
  assert.equal(missing.reason, "read_coverage_not_past_validity_window");
  assert.equal(missing.resignPermitted, false);
  assert.equal(missing.readCoverage, null);
  const inside = classifyUnknownExit({ ...base, readCoverage: { fromSeconds: 900, throughSeconds: 1000 } });
  assert.equal(inside.code, "HOLD_UNKNOWN");
  assert.equal(inside.reason, "read_coverage_not_past_validity_window");
  assert.equal(inside.resignPermitted, false);
  assert.deepEqual({ ...inside.readCoverage }, { fromSeconds: 900, throughSeconds: 1000 });
  const outside = classifyUnknownExit({ ...base, readCoverage: { fromSeconds: 900, throughSeconds: 1001 } });
  assert.equal(outside.code, "NOT_PAID_PROVEN");
  assert.equal(outside.resignPermitted, true);
  assert.equal(outside.reason, "window_passed_nonce_unconsumed_with_coverage");
  assert.deepEqual({ ...outside.readCoverage }, { fromSeconds: 900, throughSeconds: 1001 });
  const unknownStatus = classifyUnknownExit({ ...base, nonceStatusKnown: false, readCoverage: { fromSeconds: 900, throughSeconds: 2000 } });
  assert.equal(unknownStatus.code, "HOLD_UNKNOWN");
  assert.equal(unknownStatus.reason, "nonce_status_unknown");
  assert.equal(unknownStatus.resignPermitted, false);
});
