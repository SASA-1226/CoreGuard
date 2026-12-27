import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  PACKET_ID,
  SPEC,
  canonicalJson,
  gradeSettleResponse,
  packetDigest,
  recordObservation,
  runPacket,
} from "../../packages/x402/settlement-reference-v02.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PACKET = JSON.parse(readFileSync(join(REPO, "spec", "x402-settlement-reference-v0.2.json"), "utf8"));
const V01_PACKET = JSON.parse(readFileSync(join(REPO, "spec", "x402-settlement-reference-v0.1.json"), "utf8"));
const REPORT = runPacket(PACKET);
const set = new Map(REPORT.settleCases.map((c) => [c.caseId, c.actual]));
const obs = new Map(REPORT.observationCases.map((c) => [c.caseId, c.actual]));
const clone = (v) => JSON.parse(JSON.stringify(v));

const H = "0.0.1001-1766188800-000000000";
const H2 = "0.0.1001-1766188800-000000001";
const H_SDK = "0.0.1001@1766188800.000000000";
const H_LONG = "0.0.1001-1766188800-0000000000";
const NET = "hedera:testnet";
const H_CHECKABLE = { network: NET, record: "hedera-mirror-node", coldCheck: "no_wallet_no_fee" };

test("x402 settlement reference v0.2: frozen 52-vector packet passes 52/52 and v0.1 stays 44/44 untouched", async () => {
  assert.equal(PACKET.packetId, PACKET_ID);
  assert.equal(PACKET.spec, SPEC);
  assert.equal(PACKET.supersedes, "x402-settlement-reference-v0.1");
  assert.equal(REPORT.settleCases.length, 39);
  assert.equal(REPORT.observationCases.length, 13);
  assert.equal(REPORT.passed, 52);
  assert.equal(REPORT.failed, 0);
  assert.ok(CLAIM_BOUNDARY.includes("Hedera tx_hash canonical form"));
  assert.equal(packetDigest(PACKET), "b5b8934b6ab68edbc467339933a2e81c3d7636413c36c6228ab5b4998af2b773");

  // v0.1 packet and module are untouched history.
  const { runPacket: runV01 } = await import("../../packages/x402/settlement-reference.mjs");
  const v01Report = runV01(V01_PACKET);
  assert.equal(v01Report.passed, 44);
  assert.equal(v01Report.failed, 0);
  assert.equal(PACKET.settleVectors.length >= V01_PACKET.settleVectors.length, true);
});

test("x402 settlement reference v0.2: Hedera mirror-node form is canonical; SDK @/. and malformed shapes hold", () => {
  const typed = set.get("hedera-txid-mirror-dashes-typed");
  assert.equal(typed.outcome, "settled");
  assert.equal(typed.referenceGrade, "typed");
  assert.equal(typed.gradeReason, "ok");
  assert.equal(typed.checkable, true);
  assert.equal(typed.actionable, true);
  assert.equal(typed.hold, false);
  assert.equal(typed.canonicalRule, "hedera-txid-mirror-dashes");
  assert.deepEqual(typed.checkableFields, H_CHECKABLE);

  // Accept-or-hold: the SDK spelling is never repaired into the mirror form.
  const sdk = set.get("canonical-accept-or-hold");
  assert.equal(sdk.outcome, "settled");
  assert.equal(sdk.referenceGrade, "malformed");
  assert.equal(sdk.gradeReason, "noncanonical_tx_hash");
  assert.equal(sdk.hold, true);
  assert.equal(sdk.actionable, false);
  assert.equal(sdk.canonicalRule, "hedera-txid-mirror-dashes");
  assert.deepEqual(sdk.checkableFields, H_CHECKABLE);

  // Never truncate an over-long nanos field into a different transaction.
  const long = set.get("hedera-ten-digit-nanos-malformed");
  assert.equal(long.referenceGrade, "malformed");
  assert.equal(long.gradeReason, "noncanonical_tx_hash");
  assert.equal(long.hold, true);

  // Direct graded calls agree with the packet rows.
  const direct = gradeSettleResponse({
    response: { success: true, transaction: H_SDK, network: NET, reference: { type: "tx_hash", value: H_SDK } },
  });
  assert.equal(direct.referenceGrade, "malformed");
  assert.equal(direct.hold, true);
  assert.equal(direct.canonicalRule, "hedera-txid-mirror-dashes");
});

test("x402 settlement reference v0.2: outcome-before-reference, empty-transaction split, disagreement and network mismatch", () => {
  // Outcome first: pending row with a valid Hedera handle is a handle, never a success claim.
  const pending = set.get("outcome-before-reference");
  assert.equal(pending.outcome, "pending");
  assert.equal(pending.errorReason, "settlement_pending");
  assert.equal(pending.nonTerminal, true);
  assert.equal(pending.referenceGrade, "typed");
  assert.equal(pending.checkable, true);
  assert.equal(pending.actionable, false);
  assert.equal(pending.hold, false);
  assert.equal(pending.canonicalRule, "hedera-txid-mirror-dashes");

  // Typed tx_hash beside an empty transaction holds malformed; commitment is the exception.
  const emptyTx = set.get("typed-reference-empty-transaction-malformed");
  assert.equal(emptyTx.referenceGrade, "malformed");
  assert.equal(emptyTx.gradeReason, "nonempty_type_beside_empty_transaction");
  assert.equal(emptyTx.hold, true);
  const commitmentEmpty = set.get("commitment-beside-empty-transaction-typed");
  assert.equal(commitmentEmpty.referenceGrade, "typed");

  // Both spellings canonical, byte-unequal: hold and print both.
  const disagree = set.get("hedera-legacy-typed-disagreement-holds");
  assert.equal(disagree.referenceGrade, "malformed");
  assert.equal(disagree.gradeReason, "legacy_typed_disagreement");
  assert.equal(disagree.hold, true);
  assert.deepEqual(disagree.disagreement, { legacy: H, typed: H2 });
  assert.deepEqual(disagree.checkableFields, H_CHECKABLE);

  // Network disagreement holds; neither side wins.
  const mismatch = set.get("hedera-network-mismatch-holds");
  assert.equal(mismatch.referenceGrade, "malformed");
  assert.equal(mismatch.gradeReason, "network_mismatch");
  assert.equal(mismatch.hold, true);
  assert.equal(mismatch.actionable, false);

  // A network with no defined form still grades unknown rather than guessed.
  const unsupported = set.get("unsupported-network-unknown");
  assert.equal(unsupported.referenceGrade, "unknown");
  assert.equal(unsupported.gradeReason, "canonical_form_undefined_for_network");
  assert.equal(unsupported.hold, false);
  assert.equal(unsupported.canonicalRule, null);
});

test("x402 settlement reference v0.2: Hedera observation appends beside PENDING and never licenses a fresh payment", () => {
  const row = obs.get("observation-appends-never-licenses");
  assert.equal(row.state, "VERIFIED");
  assert.equal(row.nextAction, "act_only_on_verified");
  assert.equal(row.actionable, true);
  assert.equal(row.terminal, false);
  assert.equal(row.licensesFreshPayment, false);
  assert.equal(row.observationsCount, 2);
  assert.deepEqual(row.stateTrail, ["PENDING", "VERIFIED"]);

  // Direct call: prior PENDING survives with reference/network/position printed beside the new entry.
  const prior = [
    {
      state: "PENDING",
      reason: "no_receipt_yet",
      nextAction: "lookup_same_reference_later_no_retry",
      actionable: false,
      terminal: false,
      licensesFreshPayment: false,
      reference: { type: "tx_hash", value: H },
      network: NET,
      position: null,
    },
  ];
  const input = {
    reference: { type: "tx_hash", value: H },
    network: NET,
    priorObservations: prior,
    observation: {
      kind: "receipt",
      position: {
        chainId: NET,
        blockNumber: 123456,
        blockHash: "a".repeat(64),
        txHash: H,
      },
      anchorBlockHash: "a".repeat(64),
      receipt: { success: true, payer: "0.0.1001", payee: "0.0.7208", amount: "10000000", removedLog: false },
      expected: { payer: "0.0.1001", payee: "0.0.7208", amount: "10000000" },
    },
  };
  const before = canonicalJson(input);
  const record = recordObservation(input);
  assert.equal(canonicalJson(input), before, "input must not be mutated");
  assert.equal(prior.length, 1);
  assert.equal(record.observations.length, 2);
  assert.deepEqual(record.observations[0], prior[0]);
  assert.deepEqual(record.observations[0].reference, { type: "tx_hash", value: H });
  assert.equal(record.observations[0].licensesFreshPayment, false);
  assert.deepEqual(record.observations[1].reference, { type: "tx_hash", value: H });
  assert.equal(record.observations[1].network, NET);
  assert.deepEqual(record.observations[1].position, input.observation.position);
  assert.equal(record.observations[1].licensesFreshPayment, false);

  for (const [id, o] of obs) {
    assert.equal(o.licensesFreshPayment, false, `${id} must never license a fresh payment`);
  }
});

test("x402 settlement reference v0.2: negative controls bite on Hedera rows and v0.1 does not learn Hedera", async () => {
  const mutated = clone(PACKET);
  mutated.settleVectors.find((v) => v.id === "canonical-accept-or-hold").expect.referenceGrade = "typed";
  assert.equal(runPacket(mutated).failed, 1);

  const mutatedDisagree = clone(PACKET);
  mutatedDisagree.settleVectors.find((v) => v.id === "hedera-legacy-typed-disagreement-holds").expect.disagreement = null;
  assert.equal(runPacket(mutatedDisagree).failed, 1);

  const mutatedObs = clone(PACKET);
  mutatedObs.observationVectors.find((v) => v.id === "observation-appends-never-licenses").expect.licensesFreshPayment = true;
  assert.equal(runPacket(mutatedObs).failed, 1);

  // v0.1 stays on the v0.1 rule: Hedera had no defined canonical form there.
  const { gradeSettleResponse: gradeV01 } = await import("../../packages/x402/settlement-reference.mjs");
  const v01Hedera = gradeV01({
    response: { success: true, transaction: H, network: NET, reference: { type: "tx_hash", value: H } },
  });
  assert.equal(v01Hedera.referenceGrade, "unknown");
  assert.equal(v01Hedera.gradeReason, "canonical_form_undefined_for_network");

  // v0.2 treats the same row as typed, which is the additive change.
  const v02Hedera = gradeSettleResponse({
    response: { success: true, transaction: H, network: NET, reference: { type: "tx_hash", value: H } },
  });
  assert.equal(v02Hedera.referenceGrade, "typed");
  assert.equal(canonicalJson({ b: 1, a: 2 }), "{\"a\":2,\"b\":1}");
});
