import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  OBSERVATION_STATES,
  PACKET_ID,
  REFERENCE_TYPES,
  SPEC,
  canonicalJson,
  gradeSettleResponse,
  packetDigest,
  recordObservation,
  runPacket,
} from "../../packages/x402/settlement-reference.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET_PATH = join(REPO, "spec", "x402-settlement-reference-v0.1.json");
const PACKET = JSON.parse(readFileSync(PACKET_PATH, "utf8"));
const REPORT = runPacket(PACKET);
const set = new Map(REPORT.settleCases.map((c) => [c.caseId, c.actual]));
const obs = new Map(REPORT.observationCases.map((c) => [c.caseId, c.actual]));
const clone = (v) => JSON.parse(JSON.stringify(v));

const H = "0x" + "12".repeat(32);
const H2 = "0x" + "34".repeat(32);
const HUP = "0x" + "AB".repeat(32);
const NET = "eip155:84532";
const resp = (over = {}) => ({ success: true, transaction: H, network: NET, ...over });
const ref = (over = {}) => ({ type: "tx_hash", value: H, ...over });

test("x402 settlement reference: closed set, outcome first, and unknown/empty/none split across 32 settle vectors", () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.deepEqual([...REFERENCE_TYPES], ["tx_hash", "commitment", "clearing_digest", "psp_reference", "none"]);
  assert.deepEqual([...OBSERVATION_STATES], ["VERIFIED", "PENDING", "STALE", "UNKNOWN", "REFUSED"]);
  assert.ok(CLAIM_BOUNDARY.includes("VERIFIED != SAFE"));
  assert.equal(REPORT.settleCases.length, 32);
  assert.equal(REPORT.observationCases.length, 12);
  assert.equal(REPORT.passed, 44);
  assert.equal(REPORT.failed, 0);

  // Omitted / omitted type / unlisted stay unknown and are never actionable.
  for (const id of ["omitted-reference-grades-unknown", "omitted-type-grades-unknown", "unlisted-type-grades-unknown", "empty-transaction-no-reference-grades-unknown"]) {
    const row = set.get(id);
    assert.equal(row.outcome, "settled", id);
    assert.equal(row.referenceGrade, "unknown", id);
    assert.equal(row.hold, false, id);
    assert.equal(row.actionable, false, id);
  }
  assert.equal(set.get("empty-transaction-no-reference-grades-unknown").gradeReason, "reference_omitted_on_empty_transaction");

  // Outcome first: a real typed hash on pending or failed rows is a handle, not a success claim.
  const pending = set.get("settlement-pending-hash-not-success");
  assert.equal(pending.outcome, "pending");
  assert.equal(pending.nonTerminal, true);
  assert.equal(pending.referenceGrade, "typed");
  assert.equal(pending.actionable, false);
  assert.equal(pending.hold, false);
  const failed = set.get("failed-reverted-hash-typed");
  assert.equal(failed.outcome, "failed");
  assert.equal(failed.referenceGrade, "typed");
  assert.equal(failed.actionable, false);

  // none is declared absence, valid only beside success:true and an empty transaction.
  const noneOk = set.get("none-beside-success-valid");
  assert.equal(noneOk.referenceGrade, "none_declared");
  assert.equal(noneOk.actionable, true);
  assert.equal(set.get("none-beside-failure-malformed").gradeReason, "none_beside_failure");
  assert.equal(set.get("none-value-present-malformed").gradeReason, "none_value_present");
  assert.equal(set.get("none-qualifier-present-malformed").gradeReason, "none_qualifier_present");

  // Rule 7 unknown vs rule 6 malformed are distinct.
  assert.equal(set.get("missing-scheme-unknown").referenceGrade, "unknown");
  assert.equal(set.get("unknown-commitment-scheme-unknown").referenceGrade, "unknown");
  assert.equal(set.get("clearing-missing-algorithm-unknown").referenceGrade, "unknown");
  assert.equal(set.get("clearing-unrecognized-algorithm-unknown").referenceGrade, "unknown");
  assert.equal(set.get("psp-missing-issuer-unknown").referenceGrade, "unknown");
  assert.equal(set.get("missing-value-malformed").referenceGrade, "malformed");
  assert.equal(set.get("missing-value-malformed").gradeReason, "value_missing");
  assert.equal(set.get("empty-value-malformed").gradeReason, "value_empty");
  assert.equal(set.get("commitment-without-known-schemes-unknown").gradeReason, "commitment_scheme_unrecognized");
});

test("x402 settlement reference: accept-or-hold canonical form, byte-equal agreement, and network scoping", () => {
  const typed = set.get("tx-hash-canonical-typed");
  assert.equal(typed.referenceGrade, "typed");
  assert.equal(typed.checkable, true);
  assert.equal(typed.actionable, true);
  assert.equal(typed.canonicalRule, "evm-txhash-0x64hex-lowercase");
  assert.deepEqual(typed.checkableFields, { network: NET });

  // Never lowercase/pad/re-encode to make a value fit.
  assert.equal(set.get("tx-hash-uppercase-malformed").referenceGrade, "malformed");
  assert.equal(set.get("tx-hash-uppercase-malformed").gradeReason, "noncanonical_tx_hash");
  assert.equal(set.get("legacy-uppercase-transaction-malformed").gradeReason, "noncanonical_transaction");

  // Disagreement holds and prints both forms; never resolves toward either field.
  const disagree = set.get("legacy-typed-disagreement-holds");
  assert.equal(disagree.referenceGrade, "malformed");
  assert.equal(disagree.gradeReason, "legacy_typed_disagreement");
  assert.deepEqual(disagree.disagreement, { legacy: H, typed: H2 });

  // Rule 5 empty-transaction split.
  assert.equal(set.get("tx-hash-beside-empty-transaction-malformed").gradeReason, "nonempty_type_beside_empty_transaction");
  const commitmentEmpty = set.get("commitment-beside-empty-transaction-typed");
  assert.equal(commitmentEmpty.referenceGrade, "typed");
  assert.equal(commitmentEmpty.checkable, false);
  assert.equal(commitmentEmpty.actionable, true);
  assert.deepEqual(commitmentEmpty.checkableFields, { scheme: "batch-settlement/v1" });

  // Each type names what makes it checkable.
  const clearing = set.get("clearing-digest-typed");
  assert.equal(clearing.referenceGrade, "typed");
  assert.equal(clearing.checkable, true);
  assert.equal(clearing.checkableFields.algorithm, "sha256");
  assert.ok(clearing.checkableFields.bytesCovered.includes("clearing"));
  const psp = set.get("psp-reference-typed");
  assert.equal(psp.referenceGrade, "typed");
  assert.equal(psp.checkable, false);
  assert.deepEqual(psp.checkableFields, { issuer: "acme-psp/v2" });

  // Network: scoped, disagreement holds, undefined canonical form grades unknown.
  assert.equal(set.get("network-mismatch-holds").gradeReason, "network_mismatch");
  assert.equal(set.get("network-mismatch-holds").hold, true);
  assert.equal(set.get("missing-network-malformed").gradeReason, "network_missing");
  assert.equal(set.get("unsupported-network-unknown").referenceGrade, "unknown");
  assert.equal(set.get("unsupported-network-unknown").gradeReason, "canonical_form_undefined_for_network");
  const sol = set.get("solana-signature-base58-typed");
  assert.equal(sol.referenceGrade, "typed");
  assert.equal(sol.checkable, true);
  assert.equal(sol.canonicalRule, "solana-signature-base58");
  assert.deepEqual(sol.checkableFields, { network: "solana:mainnet" });

  assert.equal(set.get("malformed-envelope-no-success").outcome, "malformed_envelope");
  assert.equal(set.get("malformed-envelope-no-success").hold, true);
  assert.equal(set.get("reference-not-object").gradeReason, "reference_not_object");
});

test("x402 settlement reference: observation states are distinct, append-only, and none licenses a fresh payment", () => {
  assert.equal(obs.get("verified-receipt-anchored").state, "VERIFIED");
  assert.equal(obs.get("verified-receipt-anchored").actionable, true);
  assert.equal(obs.get("verified-receipt-anchored").nextAction, "act_only_on_verified");
  assert.equal(obs.get("verified-receipt-anchored").terminal, false);

  assert.equal(obs.get("pending-no-receipt").state, "PENDING");
  assert.equal(obs.get("pending-no-receipt").nextAction, "lookup_same_reference_later_no_retry");
  assert.equal(obs.get("pending-settlement-broadcast").state, "PENDING");

  assert.equal(obs.get("stale-block-hash-not-canonical").state, "STALE");
  assert.equal(obs.get("stale-block-hash-not-canonical").nextAction, "re_anchor_same_reference");
  assert.equal(obs.get("stale-log-removed").state, "STALE");
  assert.equal(obs.get("unknown-lookup-timeout").state, "UNKNOWN");
  assert.equal(obs.get("unknown-lookup-timeout").nextAction, "retry_same_lookup");
  assert.equal(obs.get("unknown-position-missing-on-receipt").state, "UNKNOWN");
  assert.equal(obs.get("unknown-position-missing-on-receipt").nextAction, "retry_same_lookup_with_position");

  assert.equal(obs.get("refused-reverted").state, "REFUSED");
  assert.equal(obs.get("refused-reverted").terminal, true);
  assert.equal(obs.get("refused-reverted").nextAction, "do_not_retry_payment");
  assert.equal(obs.get("refused-transfer-mismatch").state, "REFUSED");
  assert.equal(obs.get("refused-wrong-chain").state, "REFUSED");

  // Transitions append; the prior state is kept beside the new one.
  const appended = obs.get("append-preserves-prior-state");
  assert.deepEqual(appended.stateTrail, ["PENDING", "VERIFIED"]);
  assert.equal(appended.observationsCount, 2);

  // Never a fresh payment from any state.
  for (const [id, row] of obs) {
    assert.equal(row.licensesFreshPayment, false, id);
  }
  // Only VERIFIED is actionable.
  for (const [id, row] of obs) {
    assert.equal(row.actionable, row.state === "VERIFIED", id);
  }
  // REFUSED is the only terminal negative.
  for (const [id, row] of obs) {
    assert.equal(row.terminal, row.state === "REFUSED", id);
  }
});

test("x402 settlement reference: observations and graders do not mutate input, and mutated expectations fail", () => {
  const position = {
    chainId: NET,
    blockNumber: 1,
    blockHash: "0x" + "aa".repeat(32),
    txHash: H,
  };
  const expected = { payer: "0xa", payee: "0xb", amount: "10" };
  const receipt = { success: true, payer: "0xa", payee: "0xb", amount: "10", removedLog: false };
  const prior = [
    {
      state: "PENDING",
      reason: "no_receipt_yet",
      nextAction: "lookup_same_reference_later_no_retry",
      actionable: false,
      terminal: false,
      licensesFreshPayment: false,
    },
  ];
  const input = {
    reference: ref(),
    network: NET,
    priorObservations: prior,
    observation: { kind: "receipt", position, anchorBlockHash: position.blockHash, receipt, expected },
  };
  const before = canonicalJson(input);
  const record = recordObservation(input);
  assert.equal(canonicalJson(input), before, "input must not be mutated");
  assert.equal(prior.length, 1);
  assert.equal(record.observations.length, 2);
  assert.deepEqual(record.observations[0], prior[0]);
  assert.equal(record.observations[1].state, "VERIFIED");
  assert.equal(record.observations[1].network, NET);
  assert.deepEqual(record.observations[1].reference, ref());
  assert.deepEqual(record.observations[1].position, position);

  const badReceipt = recordObservation({
    ...clone(input),
    observation: { ...clone(input.observation), receipt: { ...receipt, success: false } },
  });
  assert.equal(badReceipt.observation.state, "REFUSED");

  const gradeInput = { response: resp({ reference: ref() }) };
  const gradeBefore = canonicalJson(gradeInput);
  const graded = gradeSettleResponse(gradeInput);
  assert.equal(canonicalJson(gradeInput), gradeBefore);
  assert.equal(graded.actionable, true);

  // Negative controls: flipping a canonical expectation and accepting an uppercase hash both bite.
  const mutated = clone(PACKET);
  mutated.settleVectors.find((v) => v.id === "tx-hash-uppercase-malformed").expect.referenceGrade = "typed";
  assert.equal(runPacket(mutated).failed, 1);

  const acceptedUpper = gradeSettleResponse({
    response: resp({ transaction: HUP, reference: ref({ value: HUP }) }),
  });
  assert.notEqual(acceptedUpper.referenceGrade, "typed");
  assert.equal(acceptedUpper.hold, true);

  // Unlisted type on a pending row stays unknown, not settled and not failed.
  const unknownPending = gradeSettleResponse({
    response: resp({ success: false, errorReason: "settlement_pending", reference: { type: "voucher", value: H } }),
  });
  assert.equal(unknownPending.outcome, "pending");
  assert.equal(unknownPending.referenceGrade, "unknown");
  assert.equal(unknownPending.actionable, false);

  assert.ok(packetDigest(PACKET).startsWith("6f5f4434"));
  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
});
