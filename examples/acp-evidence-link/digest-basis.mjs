#!/usr/bin/env node
/**
 * digest-basis.mjs — CG-ACP-340-DIGEST-BASIS/1.
 *
 * Makes the digest representation explicit on every row, so a reviewer can see
 * which hash a mismatch belongs to without reading the classifier source.
 *
 * ACP #340 `evidence.record_digest` is SHA-256 over the exact carried octets
 * (`exact-wire-bytes`). A proof over a canonical body hashes the RFC 8785 JCS
 * form (`jcs-canonical-json`). An HTTP body after `Content-Encoding` removal is
 * a third form (`complete-body-after-content-decoding`). All three can be
 * correct answers to different questions for the same bytes; the same digest
 * read under the wrong representation is a mismatch at a named scope.
 *
 * Each row names its representation and prints the byte count beside the hash.
 * A row with no representation name returns `representation_missing` rather
 * than guessing. An unknown name returns `representation_unsupported`; neither
 * hashes anything.
 *
 * Also carries a synthetic unsigned fixture whose execution record has a real
 * `refId` chain (`fixtures/refid-chain`): VAR/1 §8 resolves it, so the in-scope
 * path is exercised on a chain, not only on the synthetic boundary rows.
 *
 * Offline and deterministic. No network, no clock, no gate, no settlement.
 * VERIFIED != SAFE; PASS != SAFE.
 */
import { createHash } from "node:crypto";
import { gunzipSync, gzipSync, inflateSync } from "node:zlib";
import fs from "node:fs";
import path from "node:path";

import { canonicalize } from "../../packages/canonical/index.js";
import { recordFields, resolveNachweisExport } from "../../packages/agent-commerce/profiles/nachweis-v1.mjs";
import { PROKURA_FIXTURE_DIR } from "./prokura-interop.mjs";
import { classifyRecord } from "./link-scope.mjs";

export const DIGEST_BASIS_SPEC = "CG-ACP-340-DIGEST-BASIS/1";
export const DIGEST_BASIS_BOUNDARY =
  "Offline digest-representation rows and one synthetic refId-chain fixture. No network, no clock, no gate, no delivery, no settlement. A representation label names what was hashed; it does not prove the record's claim. VERIFIED != SAFE; PASS != SAFE.";

export const CHAIN_FIXTURE_DIR = "examples/acp-evidence-link/fixtures/refid-chain";
export const REPRESENTATIONS = Object.freeze([
  "exact-wire-bytes",
  "jcs-canonical-json",
  "complete-body-after-content-decoding",
]);

const asBuffer = (bytes) => (Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes));
const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** SHA-256 over exact bytes, as sha256:<64 lowercase hex>. */
export function sha256Digest(bytes) {
  return "sha256:" + sha256Hex(asBuffer(bytes));
}

/**
 * Turn received bytes into the bytes a named representation asks for.
 * Returns `{ ok: false, reason }` instead of hashing when the representation
 * cannot be produced from what is actually received.
 */
export function representationBytes({ representation, bytes, contentEncoding = null }) {
  const raw = asBuffer(bytes);
  if (representation === "exact-wire-bytes") {
    return { ok: true, input: "received_octets", bytes: raw, content_encoding_applied: null };
  }
  if (representation === "jcs-canonical-json") {
    let parsed;
    try {
      parsed = JSON.parse(raw.toString("utf8"));
    } catch {
      return { ok: false, input: "rfc8785_of_parsed_json", bytes: null, reason: "json_unreadable_for_jcs" };
    }
    try {
      const canonical = canonicalize(parsed);
      return {
        ok: true,
        input: "rfc8785_of_parsed_json",
        bytes: Buffer.from(canonical, "utf8"),
        content_encoding_applied: null,
      };
    } catch {
      return { ok: false, input: "rfc8785_of_parsed_json", bytes: null, reason: "jcs_canonicalization_failed" };
    }
  }
  if (representation === "complete-body-after-content-decoding") {
    const enc = typeof contentEncoding === "string" ? contentEncoding.trim().toLowerCase() : "";
    try {
      if (enc === "" || enc === "identity") {
        return { ok: true, input: "identity_body", bytes: raw, content_encoding_applied: "identity" };
      }
      if (enc === "gzip" || enc === "x-gzip") {
        return { ok: true, input: "gzip_decoded_body", bytes: gunzipSync(raw), content_encoding_applied: "gzip" };
      }
      if (enc === "deflate") {
        return { ok: true, input: "deflate_decoded_body", bytes: inflateSync(raw), content_encoding_applied: "deflate" };
      }
      return { ok: false, input: `content_encoding:${enc}`, bytes: null, reason: "content_encoding_unsupported" };
    } catch {
      return { ok: false, input: `content_encoding:${enc}`, bytes: null, reason: "content_decoding_failed" };
    }
  }
  return { ok: false, input: null, bytes: null, reason: "representation_unsupported" };
}

/**
 * Verify one digest row. `row` is `{ scope, representation, digest,
 * contentEncoding? }`. The result always carries scope, representation,
 * received_bytes, bytes_hashed (beside computed_digest), and the verdict.
 * Missing or unknown representation names never hash anything.
 */
export function digestRow(row, bytes) {
  const raw = asBuffer(bytes);
  const representation = typeof row?.representation === "string" ? row.representation.trim() : "";
  const cited = typeof row?.digest === "string" ? row.digest : null;
  const base = {
    spec: DIGEST_BASIS_SPEC,
    scope: row?.scope ?? null,
    representation: representation || null,
    cited_digest: cited,
    received_bytes: raw.length,
    bytes_hashed: null,
    input: null,
    content_encoding_applied: null,
    computed_digest: null,
    verdict: null,
    ok: false,
    reason: null,
  };
  if (!representation) {
    return { ...base, verdict: "representation_missing", reason: "row_does_not_name_the_representation_it_hashed" };
  }
  if (!REPRESENTATIONS.includes(representation)) {
    return { ...base, verdict: "representation_unsupported", reason: "not_one_of_the_named_representations" };
  }
  if (cited === null) {
    return { ...base, verdict: "digest_missing", reason: "row_does_not_cite_a_digest" };
  }
  const got = representationBytes({ representation, bytes: raw, contentEncoding: row?.contentEncoding ?? null });
  if (!got.ok) {
    return { ...base, input: got.input, verdict: "representation_unavailable", reason: got.reason };
  }
  const computed = sha256Digest(got.bytes);
  const match = computed === cited;
  return {
    ...base,
    input: got.input,
    content_encoding_applied: got.content_encoding_applied,
    bytes_hashed: got.bytes.length,
    computed_digest: computed,
    verdict: match ? "match" : "digest_mismatch",
    ok: match,
    reason: match ? null : "digest_differs_under_the_named_representation",
  };
}

/**
 * The profile-internal record hash, with the same treatment: SHA-256 over the
 * RFC 8785 JCS form of the profile field array, with a byte count beside the
 * hash. This is a different digest from the carried `evidence.record_digest`
 * even though both can be called "the record hash".
 */
export function internalRecordHashRow(record, scope) {
  const array = [
    record.prevHash ?? null,
    record.intent ?? null,
    record.decision ?? null,
    record.reasons ?? null,
    record.railRef ?? null,
    record.createdAt ?? null,
    recordFields(record),
  ];
  const bytes = Buffer.from(canonicalize(array), "utf8");
  const computed = sha256Digest(bytes);
  const stored = typeof record.hash === "string" ? "sha256:" + record.hash : null;
  return {
    spec: DIGEST_BASIS_SPEC,
    scope,
    representation: "jcs-canonical-json",
    input: "profile_field_array",
    bytes_hashed: bytes.length,
    computed_digest: computed,
    stored_record_hash: stored,
    verdict: stored !== null && computed === stored ? "match" : "digest_mismatch",
    ok: stored !== null && computed === stored,
  };
}

function withExpectation(row, bytes) {
  const result = digestRow(row, bytes);
  const expected = row.expect ?? "match";
  return { ...result, expected_verdict: expected, matches_expectation: result.verdict === expected };
}

/**
 * Build and verify the representation rows for the Prokura pack and the
 * synthetic refId chain. Every row carries its expected verdict so an
 * unexpected result is surfaced by name.
 */
export function verifyDigestBasis({
  packDir = path.resolve(PROKURA_FIXTURE_DIR),
  chainDir = path.resolve(CHAIN_FIXTURE_DIR),
} = {}) {
  const packPretty = fs.readFileSync(path.join(packDir, "receipt-allow.json"));
  const packCompact = fs.readFileSync(path.join(packDir, "receipt-allow-compact.json"));
  const allowVector = JSON.parse(fs.readFileSync(path.join(packDir, "vector-allow-settled.json"), "utf8"));
  const linkDigest = allowVector.checkout_session.evidence.record_digest;
  const prettyDoc = JSON.parse(packPretty.toString("utf8"));
  const { proof: _proof, ...prettyBody } = prettyDoc;
  const compactDoc = JSON.parse(packCompact.toString("utf8"));
  const { proof: _compactProof, ...compactBody } = compactDoc;
  const prettyBodyBytes = Buffer.from(JSON.stringify(prettyBody), "utf8");
  const compactBodyBytes = Buffer.from(JSON.stringify(compactBody), "utf8");
  const proofBytes = Buffer.from(canonicalize(prettyBody), "utf8");
  const proofDigest = sha256Digest(proofBytes);
  const packGzip = gzipSync(packPretty);

  const packRows = [
    withExpectation({
      scope: "link:receipt-allow:record_digest",
      representation: "exact-wire-bytes",
      digest: linkDigest,
      expect: "match",
    }, packPretty),
    withExpectation({
      scope: "link:receipt-allow-compact:record_digest",
      representation: "exact-wire-bytes",
      digest: linkDigest,
      expect: "digest_mismatch",
    }, packCompact),
    withExpectation({
      scope: "export_proof:receipt-allow:jcs_body",
      representation: "jcs-canonical-json",
      digest: proofDigest,
      expect: "match",
    }, prettyBodyBytes),
    withExpectation({
      scope: "export_proof:receipt-allow-compact:jcs_body",
      representation: "jcs-canonical-json",
      digest: proofDigest,
      expect: "match",
    }, compactBodyBytes),
    withExpectation({
      scope: "link:receipt-allow:record_digest_as_jcs_body",
      representation: "jcs-canonical-json",
      digest: linkDigest,
      expect: "digest_mismatch",
    }, packPretty),
    withExpectation({
      scope: "link:receipt-allow:missing_representation",
      digest: linkDigest,
      expect: "representation_missing",
    }, packPretty),
    withExpectation({
      scope: "link:receipt-allow:unknown_representation",
      representation: "sha256-of-guess",
      digest: linkDigest,
      expect: "representation_unsupported",
    }, packPretty),
    withExpectation({
      scope: "transport:receipt-allow:after_content_decoding",
      representation: "complete-body-after-content-decoding",
      contentEncoding: "gzip",
      digest: linkDigest,
      expect: "match",
    }, packGzip),
    withExpectation({
      scope: "transport:receipt-allow:exact_wire_bytes_compressed",
      representation: "exact-wire-bytes",
      digest: linkDigest,
      expect: "digest_mismatch",
    }, packGzip),
  ];

  const chainBytes = fs.readFileSync(path.join(chainDir, "chain-export.json"));
  const chainVector = JSON.parse(fs.readFileSync(path.join(chainDir, "vector-refid-chain.json"), "utf8"));
  const chainDoc = JSON.parse(chainBytes.toString("utf8"));
  const citedChainDigest = chainVector.checkout_session.evidence.record_digest;
  const executionRecord = chainDoc.records.find((r) => r.kind === "execution") ?? null;
  const decisionRecord = chainDoc.records.find((r) => r.kind === "pay") ?? null;
  const resolver = resolveNachweisExport(chainDoc, chainVector.receipt_id);
  const classification = classifyRecord({ bytes: chainBytes, linkDigest: citedChainDigest });
  const internalRows = [
    internalRecordHashRow(executionRecord, "refid-chain:execution:internal_record_hash"),
    internalRecordHashRow(decisionRecord, "refid-chain:decision:internal_record_hash"),
  ];
  const chainRows = [
    withExpectation({
      scope: "link:refid-chain:record_digest",
      representation: "exact-wire-bytes",
      digest: citedChainDigest,
      expect: "match",
    }, chainBytes),
    withExpectation({
      scope: "link:refid-chain:internal_record_hash_as_record_digest",
      representation: "exact-wire-bytes",
      digest: executionRecord ? "sha256:" + executionRecord.hash : null,
      expect: "digest_mismatch",
    }, chainBytes),
    withExpectation({
      scope: "link:refid-chain:record_digest_as_jcs_body",
      representation: "jcs-canonical-json",
      digest: citedChainDigest,
      expect: "digest_mismatch",
    }, chainBytes),
    withExpectation({
      scope: "link:refid-chain:missing_representation",
      digest: citedChainDigest,
      expect: "representation_missing",
    }, chainBytes),
  ];

  const unexpected = [
    ...packRows.filter((r) => !r.matches_expectation).map((r) => ({ scope: r.scope, verdict: r.verdict, expected: r.expected_verdict })),
    ...chainRows.filter((r) => !r.matches_expectation).map((r) => ({ scope: r.scope, verdict: r.verdict, expected: r.expected_verdict })),
    ...internalRows.filter((r) => !r.ok).map((r) => ({ scope: r.scope, verdict: r.verdict })),
  ];
  const chainExpectations = {
    outcome: chainVector.expected?.outcome ?? null,
    observed_outcome: classification.outcome,
    outcome_matches: classification.outcome === chainVector.expected?.outcome,
    resolver_ok: resolver.ok === true,
    resolver_codes: resolver.codes,
    decision_id: resolver.decision?.id ?? null,
    decision_id_matches: (resolver.decision?.id ?? null) === (chainVector.decision_id ?? null),
    intent: resolver.intent,
    reached: resolver.reached,
    bytes: chainBytes.length,
    link_digest: citedChainDigest,
    execution_id: executionRecord?.id ?? null,
    decision_record_id: decisionRecord?.id ?? null,
  };
  if (!chainExpectations.outcome_matches) unexpected.push({ scope: "refid-chain:outcome", verdict: classification.outcome, expected: chainExpectations.outcome });
  if (!chainExpectations.resolver_ok) unexpected.push({ scope: "refid-chain:resolver", verdict: "not_resolved", codes: resolver.codes });
  if (!chainExpectations.decision_id_matches) unexpected.push({ scope: "refid-chain:decision_id", verdict: chainExpectations.decision_id, expected: chainVector.decision_id ?? null });

  return {
    spec: DIGEST_BASIS_SPEC,
    boundary: DIGEST_BASIS_BOUNDARY,
    representations: REPRESENTATIONS,
    pack: {
      pretty_bytes: packPretty.length,
      compact_bytes: packCompact.length,
      link_digest: linkDigest,
      proof_body_bytes: proofBytes.length,
      proof_body_digest: proofDigest,
      rows: packRows,
    },
    chain: {
      vector_file: "vector-refid-chain.json",
      record_file: "chain-export.json",
      expectations: chainExpectations,
      classification: {
        outcome: classification.outcome,
        verdict: classification.verdict,
        record_class: classification.record_class,
        resolver_applicable: classification.resolver_applicable,
        carried_digest: classification.carried_digest,
        carried_bytes: classification.carried_bytes,
        internal_record_hash: classification.internal_record_hash,
      },
      internal_rows: internalRows,
      rows: chainRows,
    },
    all_outcomes_as_expected: unexpected.length === 0,
    unexpected,
  };
}

export default verifyDigestBasis;
