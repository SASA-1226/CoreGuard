#!/usr/bin/env node
/**
 * link-scope.mjs — CG-ACP-340-LINK-SCOPE/1.
 *
 * One question, one answer: given the exact carried octets of a linked record
 * and the digest an ACP `evidence` link cites, is the VAR/1 `receipt_id`
 * resolver part of the check, or is it a different question?
 *
 * Why this exists (x402/ACP thread #340, taheri-h, 2026-12-28): a pack of
 * self-contained decision receipts deliberately carries `refId: null` and no
 * execution record. Running the VAR/1 §8 resolver against such a receipt
 * reports UNEXPECTED_KIND + REF_MISSING. That is the resolver answering a
 * question the link never asked, so it is not a failure of either side. The
 * same codes on an execution record that names a decision are a real failure.
 * A tool that prints one status for both cannot tell those apart, so it will
 * either cry wolf on every decision receipt or hide a broken chain. This
 * classifier keeps them apart, mechanically.
 *
 * Three outcomes, never collapsed:
 *   out_of_pack_scope       a decision record (kind check/pay) with no
 *                           execution chain. The link digest covers the carried
 *                           bytes; the VAR/1 chain is not required. The probe
 *                           codes are reported as expected-by-scope.
 *   in_scope_resolved       an execution record whose refId resolves and whose
 *                           hashes recompute. The chain check applies and passes.
 *   in_scope_unresolved     an execution record whose chain does not resolve
 *                           (missing ref, ambiguous ref, hash mismatch). This
 *                           is a failure and says so.
 *
 * Plus the digest basis split the pack demonstrates with whitespace: the
 * export proof covers the JCS body, while the link digest covers the bytes
 * actually received. Two encodings of one record keep one internal hash and
 * produce two carried digests, and only the cited one matches.
 *
 * Offline and deterministic. No network, no clock, no gate, no settlement.
 * VERIFIED != SAFE; PASS != SAFE.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { intentHash, recordHash, resolveNachweisExport } from "../../packages/agent-commerce/profiles/nachweis-v1.mjs";
import { PROKURA_FIXTURE_DIR, PROKURA_VECTOR_NAMES, verifyNachweisDecisionExport } from "./prokura-interop.mjs";

export const LINK_SCOPE_SPEC = "CG-ACP-340-LINK-SCOPE/1";
export const LINK_SCOPE_BOUNDARY =
  "Offline classification of a cited link digest and a carried record's scope. No network, no clock, no gate, no delivery, no settlement. A verdict here says whether the chain resolver applies to this record, not that a payment happened. VERIFIED != SAFE; PASS != SAFE.";

export const DECISION_KINDS = Object.freeze(["check", "pay"]);
export const OUTCOMES = Object.freeze([
  "out_of_pack_scope",
  "in_scope_resolved",
  "in_scope_unresolved",
]);

const sha256Digest = (bytes) => "sha256:" + createHash("sha256").update(bytes).digest("hex");
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Classify one record from its exact carried octets.
 * `linkDigest` is the digest a session or order event cites, if any.
 */
export function classifyRecord({ bytes, linkDigest = null }) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  const carriedDigest = sha256Digest(buf);
  const out = {
    spec: LINK_SCOPE_SPEC,
    carried_digest: carriedDigest,
    carried_bytes: buf.length,
    record_id: null,
    kind: null,
    refId: null,
    record_class: "unknown",
    self_contained: null,
    requires_var_chain: null,
    resolver_applicable: false,
    resolver_codes: [],
    resolver_reached: [],
    probe_codes_expected_by_scope: [],
    internal_record_hash: null,
    internal_hash_recomputed: null,
    internal_hash_consistent: null,
    link_digest: typeof linkDigest === "string" ? linkDigest : null,
    link_basis: linkDigest === null ? "not_cited" : linkDigest === carriedDigest ? "carried_octets" : "mismatch",
    link_equals_internal_hash: null,
    outcome: null,
    is_failure: null,
    verdict: null,
    next_check: null,
    boundary: LINK_SCOPE_BOUNDARY,
  };

  let doc;
  try {
    doc = JSON.parse(buf.toString("utf8"));
  } catch {
    return { ...out, verdict: "record_unreadable", is_failure: true, next_check: "fix_the_carried_bytes" };
  }
  // An export that carries an execution record is a chain export: classify the
  // execution record, not whichever record happens to sit first. A decision-only
  // export still classifies its single decision record.
  const records = isObj(doc) && Array.isArray(doc.records) ? doc.records.filter(isObj) : [];
  const record = records.find((r) => r.kind === "execution") ?? records[0] ?? null;
  if (!isObj(record)) {
    return { ...out, verdict: "record_missing", is_failure: true, next_check: "carry_one_record" };
  }

  const recomputedHex = recordHash(record);
  const internalHex = typeof record.hash === "string" ? record.hash : null;
  const kind = record.kind ?? null;
  const refId = record.refId ?? null;
  const recordClass = DECISION_KINDS.includes(kind) ? "decision" : kind === "execution" ? "execution" : "unknown";

  const probe = resolveNachweisExport(doc, recomputedHex);
  const probeCodes = Array.isArray(probe.codes) ? [...probe.codes] : [];

  const base = {
    ...out,
    record_id: record.id ?? null,
    kind,
    refId,
    record_class: recordClass,
    internal_record_hash: internalHex === null ? null : "sha256:" + internalHex,
    internal_hash_recomputed: "sha256:" + recomputedHex,
    internal_hash_consistent: internalHex === null ? null : internalHex === recomputedHex,
    link_equals_internal_hash: typeof linkDigest === "string" && internalHex !== null
      ? linkDigest === "sha256:" + internalHex
      : null,
  };

  if (base.link_basis === "mismatch") {
    return {
      ...base,
      outcome: null,
      is_failure: true,
      verdict: "link_digest_mismatch",
      next_check: "compare_the_cited_digest_with_the_bytes_actually_received",
    };
  }
  if (base.internal_hash_consistent === false) {
    return {
      ...base,
      outcome: null,
      is_failure: true,
      verdict: "record_hash_mismatch",
      next_check: "the_carried_record_does_not_recompute_to_its_own_hash",
    };
  }

  if (recordClass === "decision") {
    return {
      ...base,
      self_contained: refId === null,
      requires_var_chain: false,
      resolver_applicable: false,
      resolver_codes: probeCodes,
      probe_codes_expected_by_scope: probeCodes,
      outcome: "out_of_pack_scope",
      is_failure: false,
      verdict: refId === null ? "out_of_pack_scope_self_contained_decision" : "out_of_pack_scope_decision_with_ref",
      next_check: refId === null
        ? "none_for_the_link_the_resolver_is_a_separate_question"
        : "a_decision_that_names_a_ref_may_still_need_a_holder_side_chain_read",
    };
  }

  if (recordClass === "execution") {
    const resolved = probe.ok === true;
    return {
      ...base,
      self_contained: false,
      requires_var_chain: true,
      resolver_applicable: true,
      resolver_codes: probeCodes,
      resolver_reached: Array.isArray(probe.reached) ? probe.reached : [],
      outcome: resolved ? "in_scope_resolved" : "in_scope_unresolved",
      is_failure: !resolved,
      verdict: resolved ? "in_scope_chain_resolved" : "in_scope_chain_unresolved",
      next_check: resolved ? "none_the_chain_check_passed" : "resolve_or_reject_the_named_chain",
    };
  }

  return {
    ...base,
    self_contained: null,
    requires_var_chain: null,
    resolver_applicable: null,
    resolver_codes: probeCodes,
    outcome: null,
    is_failure: true,
    verdict: "unclassified_record_kind",
    next_check: "read_the_record_kind_against_the_format_decision_kinds",
  };
}

/** The pack's two encodings of one record: one internal hash, two carried digests. */
export function basisSplitRow({ dir = PROKURA_FIXTURE_DIR } = {}) {
  const pretty = fs.readFileSync(path.join(dir, "receipt-allow.json"));
  const compact = fs.readFileSync(path.join(dir, "receipt-allow-compact.json"));
  const a = classifyRecord({ bytes: pretty });
  const b = classifyRecord({ bytes: compact });
  return {
    spec: LINK_SCOPE_SPEC,
    pretty_bytes: pretty.length,
    compact_bytes: compact.length,
    pretty_carried_digest: a.carried_digest,
    compact_carried_digest: b.carried_digest,
    same_internal_record_hash: a.internal_record_hash === b.internal_record_hash,
    carried_digests_differ: a.carried_digest !== b.carried_digest,
    one_internal_two_carried: a.internal_record_hash === b.internal_record_hash
      && a.carried_digest !== b.carried_digest,
    record_digest_and_record_hash_are_different_names:
      a.carried_digest !== a.internal_record_hash,
    boundary: LINK_SCOPE_BOUNDARY,
  };
}

/**
 * Run the classifier over the vendored pack and over synthetic boundary rows.
 * The synthetic rows exist so an in-scope failure is proven reachable: an
 * "out of scope" verdict that could never fail would be a rubber stamp.
 */
export function classifyPack({ dir = PROKURA_FIXTURE_DIR } = {}) {
  const records = [];
  for (const file of ["receipt-allow.json", "receipt-deny.json", "receipt-allow-compact.json", "receipt-allow-over-amount.json"]) {
    const bytes = fs.readFileSync(path.join(dir, file));
    const record = classifyRecord({ bytes });
    const verified = verifyNachweisDecisionExport(bytes);
    records.push({
      file,
      ...record,
      signatures_ok: verified.ok,
      carrier_checks: verified.checks,
      issues: verified.issues,
    });
  }

  const VECTOR_EXPECTED = {
    "allow-settled": { outcome: "out_of_pack_scope", failure: false },
    "refused-complete": { outcome: "out_of_pack_scope", failure: false },
    "reserialized-mismatch": { outcome: null, failure: true, verdict: "link_digest_mismatch" },
    "settled-amount-mismatch": { outcome: "out_of_pack_scope", failure: false },
    "tampered-record-digest": { outcome: null, failure: true, verdict: "link_digest_mismatch" },
  };
  const vectors = [];
  for (const name of PROKURA_VECTOR_NAMES) {
    const vector = JSON.parse(fs.readFileSync(path.join(dir, `vector-${name}.json`), "utf8"));
    const bytes = fs.readFileSync(path.join(dir, vector.record_file));
    const cited = vector.checkout_session?.evidence?.record_digest
      ?? vector.order_event?.evidence?.record_digest
      ?? null;
    const orderCited = vector.order_event?.evidence?.record_digest ?? null;
    const result = classifyRecord({ bytes, linkDigest: cited });
    const expected = VECTOR_EXPECTED[name];
    const outcomeMatches = expected.verdict
      ? result.verdict === expected.verdict && result.is_failure === expected.failure
      : result.outcome === expected.outcome && result.is_failure === expected.failure;
    vectors.push({
      vector: name,
      record_file: vector.record_file,
      cited_digest: cited,
      order_event_cites_same_digest: orderCited === null ? null : orderCited === cited,
      ...result,
      expected_outcome: expected.outcome,
      expected_failure: expected.failure,
      expected_verdict: expected.verdict ?? null,
      outcome_matches: outcomeMatches,
    });
  }

  const boundaryCases = syntheticBoundaryCases();
  const failures = [
    ...records.filter((r) => r.is_failure).map((r) => ({ scope: `receipt:${r.file}`, verdict: r.verdict })),
    ...vectors.filter((r) => !r.outcome_matches).map((r) => ({ scope: `vector:${r.vector}`, verdict: r.verdict, expected_failure: r.expected_failure })),
    ...boundaryCases.filter((r) => !r.outcome_matches)
      .map((r) => ({ scope: `boundary:${r.id}`, verdict: r.verdict, expected_failure: r.expect_failure })),
  ];
  return {
    spec: LINK_SCOPE_SPEC,
    boundary: LINK_SCOPE_BOUNDARY,
    records,
    vectors,
    basis_split: basisSplitRow({ dir }),
    boundary_cases: boundaryCases,
    all_outcomes_as_expected: failures.length === 0,
    unexpected: failures,
  };
}

/** One decision record with no chain, and execution records on both sides of a resolve. */
export function syntheticBoundaryCases() {
  const decision = {
    id: "dec-boundary-1",
    kind: "pay",
    prevHash: null,
    refId: null,
    intent: { action: "purchase", amount: "10.00" },
    intentHash: null,
    decision: "allow",
    reasons: [],
    railRef: null,
    createdAt: "2026-12-28T00:00:00Z",
  };
  decision.intentHash = intentHash(decision.intent);
  decision.hash = recordHash(decision);

  const execution = (id, refId) => {
    const record = {
      id,
      kind: "execution",
      refId,
      prevHash: decision.hash,
      intent: null,
      intentHash: decision.intentHash,
      amount: "10.00",
      decision: null,
      reasons: [],
      railRef: null,
      createdAt: "2026-12-28T00:00:01Z",
    };
    record.hash = recordHash(record);
    return record;
  };

  const rows = [];
  const add = (id, doc, { expectOutcome, expectFailure, expectCodes = [] }) => {
    const bytes = Buffer.from(JSON.stringify(doc), "utf8");
    const result = classifyRecord({ bytes, linkDigest: sha256Digest(bytes) });
    rows.push({
      id,
      ...result,
      expected_outcome: expectOutcome,
      expect_failure: expectFailure,
      expected_codes_present: expectCodes,
      codes_match: expectCodes.every((code) => result.resolver_codes.includes(code)),
      outcome_matches: (id === "execution-with-a-bad-hash-fails-in-scope"
        ? result.verdict === "record_hash_mismatch" && result.is_failure === true
        : result.outcome === expectOutcome && result.is_failure === expectFailure),
    });
  };

  add("decision-with-null-ref-is-out-of-scope", { records: [decision] }, {
    expectOutcome: "out_of_pack_scope",
    expectFailure: false,
    expectCodes: ["UNEXPECTED_KIND", "REF_MISSING"],
  });

  const resolvedExec = execution("exec-boundary-ok", decision.id);
  add("execution-resolving-its-decision-is-in-scope", { records: [resolvedExec, decision] }, {
    expectOutcome: "in_scope_resolved",
    expectFailure: false,
  });

  const missingRefExec = execution("exec-boundary-missing", "dec-that-is-not-here");
  add("execution-naming-an-absent-ref-fails-in-scope", { records: [missingRefExec, decision] }, {
    expectOutcome: "in_scope_unresolved",
    expectFailure: true,
    expectCodes: ["REF_MISSING"],
  });

  const badHashExec = execution("exec-boundary-bad-hash", decision.id);
  badHashExec.hash = "0".repeat(64);
  add("execution-with-a-bad-hash-fails-in-scope", { records: [badHashExec, decision] }, {
    expectOutcome: null,
    expectFailure: true,
  });

  const decisionBytes = Buffer.from(JSON.stringify({ records: [decision] }), "utf8");
  const wrongLink = classifyRecord({ bytes: decisionBytes, linkDigest: sha256Digest(Buffer.from("different bytes", "utf8")) });
  rows.push({
    id: "decision-with-a-wrong-link-digest-fails",
    ...wrongLink,
    expected_outcome: null,
    expect_failure: true,
    expected_codes_present: [],
    codes_match: true,
    outcome_matches: wrongLink.is_failure === true && wrongLink.verdict === "link_digest_mismatch",
  });

  return rows;
}

export default classifyPack;
