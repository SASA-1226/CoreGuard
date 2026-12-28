import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CLAIM_BOUNDARY,
  canonicalJson,
  gradeSettleResponse,
  packetDigest,
  runPacket,
} from "../../packages/x402/settlement-reference-v03.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const BASE_PATH = join(REPO, "spec", "x402-settlement-reference-v0.3.json");
const HARDENING_PATH = join(REPO, "spec", "x402-settlement-reference-v0.3-hardening.json");

const BASE = JSON.parse(readFileSync(BASE_PATH, "utf8"));
const HARDENING = JSON.parse(readFileSync(HARDENING_PATH, "utf8"));
const BASE_REPORT = runPacket(BASE);
const HARDENING_REPORT = runPacket(HARDENING);
const ROW = new Map(HARDENING_REPORT.settleCases.map((c) => [c.caseId, c.actual]));
const clone = (v) => JSON.parse(JSON.stringify(v));

const SOLANA_88 = "5".repeat(88);
const EVM_HASH = "0x" + "1".repeat(64);

test("v0.3 hardening stays additive: the frozen 62-row packet and its report digest do not move", () => {
  assert.equal(BASE_REPORT.passed, 62);
  assert.equal(BASE_REPORT.failed, 0);
  assert.equal(packetDigest(BASE), "7cf27adc883580e427e50c0d527813588852dde166ce1b4cc4650510ca9d7e57");
  const line = canonicalJson(BASE_REPORT) + "\n";
  assert.equal(Buffer.byteLength(line, "utf8"), 19891);
  assert.equal(
    createHash("sha256").update(line).digest("hex"),
    "e63bf250c65333e9ff876631082d1563c341e69c27493fff1f5a5160f32fa0b5",
  );

  assert.equal(HARDENING.packetId, "x402-settlement-reference-v0.3-hardening");
  assert.equal(HARDENING.extends, "x402-settlement-reference-v0.3");
  assert.equal(HARDENING.source.commit, "e3dc7aaa");
  assert.equal(HARDENING.source.reviewerComment, "8135501474");
  assert.equal(HARDENING.source.basePacketFrozen, true);
  assert.equal(HARDENING.settleVectors.length, 9);
  assert.equal(HARDENING.observationVectors.length, 0);
  assert.equal(HARDENING_REPORT.passed, 9);
  assert.equal(HARDENING_REPORT.failed, 0);
  assert.equal(packetDigest(HARDENING), "c2c2955405fb51c4c0fb86bf1c980fa8ca70f6e4a028dcb9cc97acabc1af646c");
  const hardLine = canonicalJson(HARDENING_REPORT) + "\n";
  assert.equal(Buffer.byteLength(hardLine, "utf8"), 3151);
  assert.equal(
    createHash("sha256").update(hardLine).digest("hex"),
    "b3a14c8fb8c2c61b7844382d141986e4d8fcb6cffa14066aeb96edcab4b4ed79",
  );
});

test("a known CAIP-2 family with an empty reference holds malformed on every family and every reference type", () => {
  for (const id of [
    "solana-empty-caip2-reference-malformed",
    "eip155-empty-caip2-reference-malformed",
    "hedera-empty-caip2-reference-malformed",
  ]) {
    const row = ROW.get(id);
    assert.equal(row.referenceGrade, "malformed", id);
    assert.equal(row.gradeReason, "network_reference_invalid", id);
    assert.equal(row.hold, true, id);
    assert.equal(row.actionable, false, id);
    assert.equal(row.checkable, false, id);
    assert.equal(row.canonicalRule, null, id);
    assert.equal(row.outcome, "settled", id);
  }

  // Not tx_hash-only: a commitment that matches its scheme pattern still holds
  // malformed when the network reference is empty.
  const commitment = ROW.get("commitment-empty-caip2-reference-malformed");
  assert.equal(commitment.referenceGrade, "malformed");
  assert.equal(commitment.gradeReason, "network_reference_invalid");
  assert.equal(commitment.hold, true);

  const spaced = ROW.get("solana-caip2-reference-with-space-malformed");
  assert.equal(spaced.gradeReason, "network_reference_invalid");
  assert.equal(spaced.hold, true);
  const secondColon = ROW.get("solana-caip2-second-colon-malformed");
  assert.equal(secondColon.gradeReason, "network_reference_invalid");
  assert.equal(secondColon.hold, true);

  // Direct calls: the bare prefix is not a network, and a real one still types.
  const bare = gradeSettleResponse({
    response: { success: true, transaction: SOLANA_88, network: "solana:", reference: { type: "tx_hash", value: SOLANA_88 } },
  });
  assert.equal(bare.referenceGrade, "malformed");
  assert.equal(bare.gradeReason, "network_reference_invalid");
  const real = gradeSettleResponse({
    response: {
      success: true,
      transaction: SOLANA_88,
      network: "solana:mainnet",
      reference: { type: "tx_hash", value: SOLANA_88 },
    },
  });
  assert.equal(real.referenceGrade, "typed");
  assert.equal(real.hold, false);
  assert.deepEqual(real.checkableFields, { network: "solana:mainnet", decodedBytes: 64 });

  // Other networks keep the rule-7 seam: an unrecognized network without a form
  // still grades unknown, never malformed.
  const cosmos = gradeSettleResponse({
    response: {
      success: true,
      transaction: "opaque",
      network: "cosmos:cosmoshub-4",
      reference: { type: "tx_hash", value: "opaque" },
    },
    recognizedNetworks: ["cosmos:*"],
  });
  assert.equal(cosmos.referenceGrade, "unknown");
  assert.equal(cosmos.gradeReason, "recognized_network_without_canonical_form");
});

test("section 9: settlement_pending beside an empty transaction holds malformed, and a carried transaction still grades pending", () => {
  const empty = ROW.get("settlement-pending-empty-transaction-malformed");
  assert.equal(empty.outcome, "pending");
  assert.equal(empty.errorReason, "settlement_pending");
  assert.equal(empty.nonTerminal, true);
  assert.equal(empty.referenceGrade, "malformed");
  assert.equal(empty.gradeReason, "settlement_pending_without_transaction");
  assert.equal(empty.hold, true);
  assert.equal(empty.actionable, false);

  // A whitespace-only transaction is blank too (review comment 8151430825).
  // It used to fall through reference_omitted and grade unknown, hold false.
  const whitespace = ROW.get("settlement-pending-whitespace-transaction-malformed");
  assert.equal(whitespace.outcome, "pending");
  assert.equal(whitespace.nonTerminal, true);
  assert.equal(whitespace.referenceGrade, "malformed");
  assert.equal(whitespace.gradeReason, "settlement_pending_without_transaction");
  assert.equal(whitespace.hold, true);
  assert.equal(whitespace.actionable, false);

  for (const blank of [" ", "\t", "\n  "]) {
    const omitted = gradeSettleResponse({
      response: {
        success: false,
        errorReason: "settlement_pending",
        transaction: blank,
        network: "solana:mainnet",
      },
    });
    assert.equal(omitted.gradeReason, "settlement_pending_without_transaction", JSON.stringify(blank));
    assert.equal(omitted.hold, true, JSON.stringify(blank));
    const typed = gradeSettleResponse({
      response: {
        success: false,
        errorReason: "settlement_pending",
        transaction: blank,
        network: "solana:mainnet",
        reference: { type: "tx_hash", value: SOLANA_88 },
      },
    });
    assert.equal(typed.gradeReason, "settlement_pending_without_transaction", JSON.stringify(blank));
    assert.equal(typed.hold, true, JSON.stringify(blank));
  }

  const carried = ROW.get("settlement-pending-with-transaction-stays-pending");
  assert.equal(carried.outcome, "pending");
  assert.equal(carried.nonTerminal, true);
  assert.equal(carried.referenceGrade, "typed");
  assert.equal(carried.canonicalRule, "solana-signature-base58-64bytes");
  assert.equal(carried.hold, false);
  assert.equal(carried.actionable, false);
  assert.equal(carried.checkable, true);

  // The MUST is about the transaction, not the reference: an empty transaction
  // with a carried reference still holds malformed.
  const pendingNoTx = gradeSettleResponse({
    response: {
      success: false,
      errorReason: "settlement_pending",
      transaction: "",
      network: "solana:mainnet",
      reference: { type: "tx_hash", value: SOLANA_88 },
    },
  });
  assert.equal(pendingNoTx.gradeReason, "settlement_pending_without_transaction");
  assert.equal(pendingNoTx.hold, true);

  // A failed response is untouched by the pending rule.
  const failed = gradeSettleResponse({
    response: {
      success: false,
      errorReason: "insufficient_funds",
      transaction: "",
      network: "eip155:84532",
    },
  });
  assert.equal(failed.outcome, "failed");
  assert.equal(failed.nonTerminal, false);
  assert.equal(failed.gradeReason, "reference_omitted_on_empty_transaction");
  assert.equal(failed.hold, false);

  // Nor is a settled response with an empty transaction and no reference.
  const settled = gradeSettleResponse({
    response: { success: true, transaction: "", network: "eip155:84532", reference: { type: "none" } },
  });
  assert.equal(settled.referenceGrade, "none_declared");
  assert.equal(settled.hold, false);
  assert.equal(settled.actionable, true);
});

test("the hardening rows agree with direct calls, keep EVM/Solana rules intact and never mutate their input", () => {
  const direct = gradeSettleResponse({
    response: { success: true, transaction: EVM_HASH, network: "eip155:", reference: { type: "tx_hash", value: EVM_HASH } },
  });
  assert.equal(canonicalJson(direct), canonicalJson(ROW.get("eip155-empty-caip2-reference-malformed")));

  const input = {
    response: {
      success: true,
      transaction: EVM_HASH,
      network: "eip155:8453",
      reference: { type: "tx_hash", value: EVM_HASH },
    },
  };
  const snapshot = clone(input);
  const result = gradeSettleResponse(input);
  assert.equal(result.referenceGrade, "typed");
  assert.equal(result.canonicalRule, "evm-txhash-0x64hex-lowercase");
  assert.deepEqual(input, snapshot);

  assert.ok(CLAIM_BOUNDARY.includes("A CAIP-2 network in a known family whose reference is empty"));
  assert.ok(CLAIM_BOUNDARY.includes("settlement_pending response must carry a non-empty transaction"));
  assert.ok(CLAIM_BOUNDARY.includes("empty or whitespace-only transaction"));
  assert.ok(HARDENING.rules[0].includes("no bare prefix, no whitespace, no second colon"));
  assert.ok(HARDENING.rules[1].includes("must carry a non-empty transaction"));
  assert.ok(HARDENING.rules[1].includes("empty or whitespace-only transaction"));
});

test("negative controls: moving either hardening expectation turns the packet red", () => {
  const bare = clone(HARDENING);
  bare.settleVectors.find((v) => v.id === "solana-empty-caip2-reference-malformed").expect.referenceGrade = "typed";
  assert.equal(runPacket(bare).failed, 1);

  const network = clone(HARDENING);
  network.settleVectors.find((v) => v.id === "eip155-empty-caip2-reference-malformed").expect.hold = false;
  assert.equal(runPacket(network).failed, 1);

  const pending = clone(HARDENING);
  pending.settleVectors.find((v) => v.id === "settlement-pending-empty-transaction-malformed").expect.hold = false;
  assert.equal(runPacket(pending).failed, 1);

  const whitespace = clone(HARDENING);
  whitespace.settleVectors.find((v) => v.id === "settlement-pending-whitespace-transaction-malformed").expect.hold = false;
  assert.equal(runPacket(whitespace).failed, 1);

  const control = clone(HARDENING);
  control.settleVectors.find((v) => v.id === "settlement-pending-with-transaction-stays-pending").expect.outcome = "settled";
  assert.equal(runPacket(control).failed, 1);
});
