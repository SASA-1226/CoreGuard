import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  PROKURA_FIXTURE_DIR,
  PROKURA_INTEROP_SPEC,
  PROKURA_RECEIPT_FILES,
  PROKURA_UPSTREAM_COMMIT,
  PROKURA_VECTOR_NAMES,
  didKeyEd25519,
  sha256Digest,
  verifyFixtureSourcePin,
  verifyNachweisDecisionExport,
  verifyProkuraPack,
  verifyProkuraReceipts,
  verifyProkuraVector,
} from "../../examples/acp-evidence-link/prokura-interop.mjs";
import { resolveNachweisExport } from "../../packages/agent-commerce/profiles/nachweis-v1.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.join(HERE, "..", "..");
const DIR = path.join(REPO, PROKURA_FIXTURE_DIR);

test("ACP #340 prokura interop pack: source commit e65da76 is pinned per file", () => {
  const pin = verifyFixtureSourcePin({ dir: DIR });
  assert.equal(pin.commit, PROKURA_UPSTREAM_COMMIT);
  assert.equal(pin.ok, true);
  assert.equal(pin.files_pinned, 20);
  assert.deepEqual(pin.mismatches, []);
});

test("ACP #340 prokura interop pack: all five vectors match the pack's own reports", () => {
  const result = verifyProkuraPack({ dir: DIR });
  assert.equal(result.spec, PROKURA_INTEROP_SPEC);
  assert.equal(result.all_match, true);
  assert.deepEqual(result.disagreements, []);
  assert.equal(result.vectors.length, PROKURA_VECTOR_NAMES.length);
  for (const vector of result.vectors) {
    assert.equal(vector.matches_pack_report, true, `${vector.name}: ${JSON.stringify(vector.disagreements)}`);
    assert.equal(vector.measured.record_octets_match_file, true);
    assert.equal(vector.measured.terms_octets_match_file, true);
  }
});

test("ACP #340 vector: allow-settled hashes exact carried octets and matches the approved line", () => {
  const v = verifyProkuraVector({ dir: DIR, name: "allow-settled" });
  assert.equal(v.computed.ok, true);
  assert.equal(v.computed.recordDigest, "OK");
  assert.equal(v.computed.termsDigest, "OK");
  assert.equal(v.computed.nachweis, "OK");
  assert.equal(v.computed.link, "MATCH");
  assert.equal(v.computed.settledLine, "MATCH");
  assert.equal(v.computed.order, "PRESENT");
  assert.equal(v.computed.decision, "allow");
  assert.equal(v.measured.record_file, "receipt-allow.json");
  assert.equal(v.measured.carried_record_digest, "sha256:19605dd7323c94c3c3e3e44e5b9a840effefe2f5cd910c8fb986e7199e7549fe");
  assert.equal(v.measured.carried_terms_digest, "sha256:485bff61a88123957de07a27880f93f40b20a5f9fbf479621928a29072120b83");
  assert.equal(v.measured.internal_record_hash, "b32b8cca37654480060e9be8f502a91c6d7a6fc7c64c192359101e1a99af7f0f");
  assert.equal(v.measured.carried_equals_internal_hash, false);
  assert.equal(v.measured.settled_amount_minor, 2400);
  assert.equal(v.measured.approved_amount_minor, 2400);
});

test("ACP #340 vector: reserialization splits record_digest from the internal record hash", () => {
  const v = verifyProkuraVector({ dir: DIR, name: "reserialized-mismatch" });
  assert.equal(v.computed.ok, false);
  assert.equal(v.computed.recordDigest, "FAIL");
  assert.equal(v.computed.nachweis, "OK");
  assert.equal(v.computed.link, "MISMATCH");
  assert.equal(v.computed.settledLine, "MATCH");
  assert.equal(v.measured.record_file, "receipt-allow-compact.json");
  assert.equal(v.measured.carried_record_digest, "sha256:f01a904be64e727ffff1feecdbad9275cf93c2707fe43edcb8b5a947ff7788d3");
  assert.equal(v.measured.internal_record_hash, "b32b8cca37654480060e9be8f502a91c6d7a6fc7c64c192359101e1a99af7f0f");
  assert.equal(v.measured.carried_equals_internal_hash, false);
});

test("ACP #340 vector: settled amount mismatch keeps both digests OK and fails the line comparison", () => {
  const v = verifyProkuraVector({ dir: DIR, name: "settled-amount-mismatch" });
  assert.equal(v.computed.ok, false);
  assert.equal(v.computed.recordDigest, "OK");
  assert.equal(v.computed.termsDigest, "OK");
  assert.equal(v.computed.nachweis, "OK");
  assert.equal(v.computed.link, "MATCH");
  assert.equal(v.computed.settledLine, "MISMATCH");
  assert.equal(v.measured.record_file, "receipt-allow-over-amount.json");
  assert.equal(v.measured.settled_amount_minor, 3600);
  assert.equal(v.measured.approved_amount_minor, 2400);
});

test("ACP #340 vector: refused complete keeps a deny link with no order", () => {
  const v = verifyProkuraVector({ dir: DIR, name: "refused-complete" });
  assert.equal(v.computed.ok, true);
  assert.equal(v.computed.link, "MATCH");
  assert.equal(v.computed.settledLine, "NOT_CHECKED");
  assert.equal(v.computed.order, "ABSENT");
  assert.equal(v.computed.decision, "deny");
  assert.equal(v.computed.charged, false);
  assert.equal(v.measured.record_file, "receipt-deny.json");
  assert.equal(v.measured.receipt_ok, true);
});

test("ACP #340 vector: rewritten record_digest fails the carried-octet check while the receipt verifies", () => {
  const v = verifyProkuraVector({ dir: DIR, name: "tampered-record-digest" });
  assert.equal(v.computed.ok, false);
  assert.equal(v.computed.recordDigest, "FAIL");
  assert.equal(v.computed.nachweis, "OK");
  assert.equal(v.computed.link, "MISMATCH");
  assert.equal(v.measured.record_file, "receipt-allow.json");
  assert.equal(v.measured.receipt_ok, true);
});

test("ACP #340 receipts: hashes, signatures, agent signature and export proof verify independently", () => {
  const receipts = verifyProkuraReceipts({ dir: DIR });
  assert.equal(receipts.length, PROKURA_RECEIPT_FILES.length);
  for (const r of receipts) {
    assert.equal(r.matches_pack_report, true, `${r.receipt_file}: ${JSON.stringify(r.disagreements)}`);
    assert.equal(r.measured.record_signature_ok, true);
    assert.equal(r.measured.agent_signature_ok, true);
    assert.equal(r.measured.export_proof_ok, true);
  }
  const compact = receipts.find((r) => r.receipt_file === "receipt-allow-compact.json");
  const pretty = receipts.find((r) => r.receipt_file === "receipt-allow.json");
  assert.equal(compact.measured.internal_record_hash, pretty.measured.internal_record_hash);
  assert.notEqual(compact.measured.carried_digest, pretty.measured.carried_digest);
  assert.equal(sha256Digest(fs.readFileSync(path.join(DIR, "receipt-allow.json"))), pretty.measured.carried_digest);
  assert.equal(sha256Digest(fs.readFileSync(path.join(DIR, "receipt-allow-compact.json"))), compact.measured.carried_digest);
});

test("ACP #340 scope: pack receipts are self-contained decisions, not VAR/1 execution records", () => {
  const doc = JSON.parse(fs.readFileSync(path.join(DIR, "receipt-allow.json"), "utf8"));
  const hash = doc.records[0].hash;
  const resolver = resolveNachweisExport(doc, hash);
  assert.equal(resolver.ok, false);
  assert.deepEqual(resolver.codes, ["UNEXPECTED_KIND", "REF_MISSING"]);
  assert.equal(doc.records[0].kind, "pay");
  assert.equal(doc.records[0].refId, null);
  const direct = verifyNachweisDecisionExport(fs.readFileSync(path.join(DIR, "receipt-allow.json")));
  assert.equal(direct.ok, true);
  assert.equal(direct.checks.record_hash, true);
  assert.equal(direct.checks.record_signature, true);
  assert.equal(direct.checks.agent_signature, true);
  assert.equal(direct.checks.export_proof, true);
});

test("ACP #340 signature check: editing a signed field invalidates the export proof", () => {
  const original = fs.readFileSync(path.join(DIR, "receipt-allow.json"));
  const tampered = Buffer.from(original.toString("utf8").replace('"24.00"', '"24.01"'), "utf8");
  assert.notEqual(tampered.length, 0);
  assert.notEqual(Buffer.compare(tampered, original), 0);
  const result = verifyNachweisDecisionExport(tampered);
  assert.equal(result.ok, false);
  assert.equal(result.checks.export_proof, false);
  assert.equal(result.checks.record_hash, false);
  assert.ok(result.issues.includes("EXPORT_PROOF_FAIL"));
  assert.notEqual(result.carried_digest, sha256Digest(original));
});

test("ACP #340 did:key decoder only accepts Ed25519 multicodec keys", () => {
  assert.ok(didKeyEd25519("did:key:z6Mkenb82ES2PxS5CARSsR7KtEcMG8vw9DRkzuYxHKX8ukNq"));
  assert.equal(didKeyEd25519("did:key:z6Mkenb82ES2PxS5CARSsR7KtEcMG8vw9DRkzuYxHKX8ukNq#key-1"), null);
  assert.equal(didKeyEd25519("did:web:example.com"), null);
  assert.equal(typeof crypto.createHash, "function");
});
