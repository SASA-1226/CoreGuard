/**
 * CoreGuard x402 external verifier cross-check (CG-X402-EXT/1) - pure, offline.
 *
 * Scope: the free BIU verifier envelope (`biu-x402-settlement/v1`) exercised
 * on CoreGuard issue #146. This module compares an external verifier verdict
 * with CoreGuard's own pure receipt rules re-derived from the evidence that
 * same response returned. It makes no network call, reads no chain, holds no
 * key and never licenses a fresh payment.
 *
 * BOUNDARIES: a matching cross-check says the external verdict and its own
 * returned evidence are consistent with the caller's expected payment under
 * verifyEvmSettlementReceipt. It does not prove the returned evidence came
 * from a chain. VERIFIED != SAFE.
 */
import { verifyEvmSettlementReceipt } from "./machine-economy.mjs";

export const X402_EXTERNAL_VERIFIER_VERSION = "CG-X402-EXT/1";
export const BIU_SETTLEMENT_SCHEMA = "biu-x402-settlement/v1";
export const EXTERNAL_VERDICTS = Object.freeze(["settled", "rejected", "pending", "unavailable", "contradictory"]);
export const EXTERNAL_VERIFIER_BOUNDARY =
  "deterministic offline cross-check of a caller-supplied external verifier response against the evidence that response returned; " +
  "no network call, no chain read, no key, no payment; a matching cross-check is consistency, not settlement confirmation, and never licenses a fresh payment; VERIFIED != SAFE.";

const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isAddress = (v) => /^0x[0-9a-fA-F]{40}$/.test(String(v ?? ""));
const isTxHash = (v) => /^0x[0-9a-fA-F]{64}$/.test(String(v ?? ""));
const lower = (v) => String(v ?? "").toLowerCase();
const isDigits = (v) => typeof v === "string" && /^\d+$/.test(v);

/**
 * validateBiuEnvelope - strict shape check for the BIU free verifier envelope.
 * Any deviation is named; the caller grades an invalid envelope inconclusive,
 * never as payment failure.
 */
export function validateBiuEnvelope(response) {
  if (!isObj(response)) return { valid: false, issues: ["ENVELOPE_NOT_OBJECT"] };
  const issues = [];
  if (response.ok !== true) issues.push("ENVELOPE_OK_NOT_TRUE");
  if (response.schema !== BIU_SETTLEMENT_SCHEMA) issues.push("ENVELOPE_SCHEMA_MISMATCH");
  if (response.readOnly !== true) issues.push("ENVELOPE_READONLY_NOT_TRUE");
  if (response.fundsMoved !== false) issues.push("ENVELOPE_FUNDS_MOVED_NOT_FALSE");
  if (response.stored !== false) issues.push("ENVELOPE_STORED_NOT_FALSE");
  if (!EXTERNAL_VERDICTS.includes(response.verdict)) issues.push("ENVELOPE_VERDICT_UNLISTED");
  if (response.verdict === "settled" && !["authorization", "amount-only"].includes(response.boundBy)) {
    issues.push("ENVELOPE_SETTLED_BOUNDBY_INVALID");
  }
  return { valid: issues.length === 0, issues };
}

function validateRequest(request) {
  if (!isObj(request)) return { valid: false, issues: ["REQUEST_NOT_OBJECT"], chainId: null };
  const issues = [];
  if (!isTxHash(request.transaction)) issues.push("REQUEST_TX_HASH_INVALID");
  const net = typeof request.network === "string" ? /^eip155:(\d+)$/.exec(request.network) : null;
  if (!net) issues.push("REQUEST_NETWORK_UNSUPPORTED");
  if (!isAddress(request.payTo)) issues.push("REQUEST_PAY_TO_INVALID");
  if (!isAddress(request.payer)) issues.push("REQUEST_PAYER_INVALID");
  if (!(isDigits(request.amount) && BigInt(request.amount) > 0n)) issues.push("REQUEST_AMOUNT_INVALID");
  return { valid: issues.length === 0, issues, chainId: net ? Number(net[1]) : null };
}

function buildReceiptFromEvidence(evidence, minConfirmations) {
  if (!isObj(evidence)) return { issues: ["EVIDENCE_NOT_OBJECT"], receipt: null, finality: null, meta: null };
  const issues = [];
  if (!isTxHash(evidence.transaction)) issues.push("EVIDENCE_TX_HASH_INVALID");
  if (!isAddress(evidence.token)) issues.push("EVIDENCE_TOKEN_INVALID");
  if (!isAddress(evidence.from)) issues.push("EVIDENCE_FROM_INVALID");
  if (!isAddress(evidence.to)) issues.push("EVIDENCE_TO_INVALID");
  if (!isDigits(evidence.amount)) issues.push("EVIDENCE_AMOUNT_INVALID");
  if (!isDigits(evidence.blockNumber)) issues.push("EVIDENCE_BLOCK_NUMBER_INVALID");
  if (!isDigits(evidence.finalizedHeight)) issues.push("EVIDENCE_FINALIZED_HEIGHT_INVALID");
  if (evidence.blockHash !== undefined && !/^0x[0-9a-fA-F]{64}$/.test(evidence.blockHash)) issues.push("EVIDENCE_BLOCK_HASH_INVALID");
  if (issues.length > 0) return { issues, receipt: null, finality: null, meta: null };
  const word = (a) => `0x${a.slice(2).toLowerCase().padStart(64, "0")}`;
  const receipt = {
    status: 1,
    transactionHash: evidence.transaction,
    logs: [{
      address: evidence.token,
      topics: [TRANSFER_TOPIC, word(evidence.from), word(evidence.to)],
      data: `0x${BigInt(evidence.amount).toString(16).padStart(64, "0")}`,
    }],
  };
  const finality = {
    blockNumber: Number(evidence.blockNumber),
    headBlockNumber: Number(evidence.finalizedHeight),
    minConfirmations,
  };
  const meta = {
    transaction: lower(evidence.transaction),
    token: lower(evidence.token),
    from: lower(evidence.from),
    to: lower(evidence.to),
    amount: BigInt(evidence.amount).toString(),
    blockNumber: evidence.blockNumber,
    blockHash: evidence.blockHash ?? null,
    finalizedHeight: evidence.finalizedHeight,
    blockTimestamp: evidence.blockTimestamp ?? null,
    logIndex: evidence.logIndex ?? null,
  };
  return { issues: [], receipt, finality, meta };
}

function crossCheckEvidence({ request, chainId, evidence, minConfirmations, expectedTokenAddress }) {
  const built = buildReceiptFromEvidence(evidence, minConfirmations);
  if (built.issues.length > 0) return { built, cross: null, issues: built.issues, extraIssues: [], tokenPinned: expectedTokenAddress !== null };
  const cross = verifyEvmSettlementReceipt({
    challenge: {
      accepts: [{
        scheme: "exact",
        network: request.network,
        chainId,
        asset: "USDC",
        assetAddress: evidence.token,
        amount: request.amount,
        payTo: request.payTo,
      }],
    },
    receipt: built.receipt,
    chainId,
    tokenAddress: evidence.token,
    finality: built.finality,
  });
  const extraIssues = [];
  if (lower(evidence.transaction) !== lower(request.transaction)) extraIssues.push("EVIDENCE_TX_MISMATCH");
  if (cross.payer !== lower(request.payer)) extraIssues.push("PAYER_MISMATCH");
  if (expectedTokenAddress !== null && lower(evidence.token) !== expectedTokenAddress) extraIssues.push("TOKEN_MISMATCH");
  return { built, cross, issues: [...cross.issues, ...extraIssues], extraIssues, tokenPinned: expectedTokenAddress !== null };
}

/**
 * crossCheckExternalVerifierResponse - compare an external verifier response
 * with CoreGuard's pure receipt rules applied to its own returned evidence.
 *
 * Verdicts:
 *   AGREES_SETTLED        external settled (boundBy authorization) + evidence verifies
 *   AGREES_REJECTED       external rejected; returned evidence does not satisfy the request,
 *                         or the rejected payload carried no evidence block (rederived:false)
 *   CONTRADICTORY         the verdict and its own returned evidence disagree, or the
 *                         response is about a different transaction/network
 *   INCONCLUSIVE          invalid envelope, pending/unavailable/contradictory external
 *                         verdict, invalid request, or amount-only binding
 *
 * licensesFreshPayment is false in every outcome. Inputs are never mutated.
 */
export function crossCheckExternalVerifierResponse(input = {}) {
  const request = input.request;
  const response = input.response;
  const minConfirmations = Number.isInteger(input.minConfirmations) && input.minConfirmations >= 1 ? input.minConfirmations : 12;
  const expectedTokenAddress = typeof input.expectedTokenAddress === "string" && isAddress(input.expectedTokenAddress)
    ? lower(input.expectedTokenAddress)
    : null;
  if (input.expectedTokenAddress !== undefined && expectedTokenAddress === null) {
    return {
      spec: X402_EXTERNAL_VERIFIER_VERSION, type: "external_verifier_crosscheck",
      verdict: "INCONCLUSIVE", reason: "expected_token_address_invalid", issues: ["EXPECTED_TOKEN_ADDRESS_INVALID"],
      crossVerdict: "NOT_ASSESSED", crossIssues: [], evidenceSupplied: false, rederived: false,
      licensesFreshPayment: false, boundary: EXTERNAL_VERIFIER_BOUNDARY,
    };
  }
  const base = {
    spec: X402_EXTERNAL_VERIFIER_VERSION,
    type: "external_verifier_crosscheck",
    externalVerdict: isObj(response) && typeof response.verdict === "string" ? response.verdict : null,
    externalBoundBy: isObj(response) && typeof response.boundBy === "string" ? response.boundBy : null,
    externalReason: isObj(response) && typeof response.reason === "string" ? response.reason : null,
    crossVerdict: "NOT_ASSESSED",
    crossIssues: [],
    evidenceSupplied: false,
    rederived: false,
    tokenPinned: expectedTokenAddress !== null,
    licensesFreshPayment: false,
    checks: [],
    boundary: EXTERNAL_VERIFIER_BOUNDARY,
  };
  const reqCheck = validateRequest(request);
  if (!reqCheck.valid) {
    return { ...base, verdict: "INCONCLUSIVE", reason: "request_invalid", issues: reqCheck.issues, checks: ["request_validated"] };
  }
  const env = validateBiuEnvelope(response);
  if (!env.valid) {
    return { ...base, verdict: "INCONCLUSIVE", reason: "envelope_invalid", issues: env.issues, checks: ["envelope_validated"] };
  }
  if (response.network !== undefined && lower(response.network) !== lower(request.network)) {
    return { ...base, verdict: "CONTRADICTORY", reason: "response_network_mismatch", issues: ["RESPONSE_NETWORK_MISMATCH"], checks: ["envelope_validated", "response_matches_request_scope"] };
  }
  if (response.transaction !== undefined && lower(response.transaction) !== lower(request.transaction)) {
    return { ...base, verdict: "CONTRADICTORY", reason: "response_transaction_mismatch", issues: ["RESPONSE_TRANSACTION_MISMATCH"], checks: ["envelope_validated", "response_matches_request_scope"] };
  }
  if (response.verdict === "pending" || response.verdict === "unavailable" || response.verdict === "contradictory") {
    return { ...base, verdict: "INCONCLUSIVE", reason: `external_${response.verdict}`, checks: ["envelope_validated", "external_verdict_nonterminal"] };
  }

  const evidenceSupplied = isObj(response.evidence);
  if (response.verdict === "settled") {
    if (!evidenceSupplied) {
      return { ...base, verdict: "CONTRADICTORY", reason: "settled_without_evidence", issues: ["EVIDENCE_MISSING"], checks: ["envelope_validated", "settled_evidence_present"] };
    }
    const checked = crossCheckEvidence({ request, chainId: reqCheck.chainId, evidence: response.evidence, minConfirmations, expectedTokenAddress });
    const common = {
      ...base,
      evidenceSupplied: true,
      tokenPinned: checked.tokenPinned,
      crossVerdict: checked.cross ? checked.cross.verdict : "NOT_ASSESSED",
      crossIssues: [...new Set(checked.issues)],
      network: request.network,
      chainId: reqCheck.chainId,
      transaction: checked.built.meta ? checked.built.meta.transaction : lower(request.transaction),
      payer: checked.cross ? checked.cross.payer : null,
      amountBaseUnits: checked.cross ? checked.cross.amountBaseUnits : null,
      tokenAddress: checked.cross ? checked.cross.tokenAddress : null,
      finality: checked.cross ? checked.cross.finality : null,
      blockNumber: checked.built.meta ? checked.built.meta.blockNumber : null,
      blockHash: checked.built.meta ? checked.built.meta.blockHash : null,
      blockTimestamp: checked.built.meta ? checked.built.meta.blockTimestamp : null,
      logIndex: checked.built.meta ? checked.built.meta.logIndex : null,
      finalizedHeight: checked.built.meta ? checked.built.meta.finalizedHeight : null,
    };
    if (!checked.cross) {
      return { ...common, verdict: "CONTRADICTORY", reason: "settled_evidence_malformed", issues: checked.issues, checks: ["envelope_validated", "settled_evidence_present", "evidence_shape_valid"] };
    }
    if (checked.issues.length > 0 || checked.cross.verdict !== "VERIFIED") {
      return { ...common, rederived: true, verdict: "CONTRADICTORY", reason: "settled_but_crosscheck_failed", issues: [], checks: ["envelope_validated", "settled_evidence_present", "coreguard_pure_receipt_rejected_evidence"] };
    }
    if (response.boundBy !== "authorization") {
      return { ...common, rederived: true, verdict: "INCONCLUSIVE", reason: "bound_by_amount_only", issues: [], checks: ["envelope_validated", "settled_evidence_present", "coreguard_pure_receipt_verified", "authorization_binding_absent"] };
    }
    return {
      ...common,
      rederived: true,
      verdict: "AGREES_SETTLED",
      reason: "external_settled_and_returned_evidence_matches_request_under_coreguard_rules",
      issues: [],
      checks: ["envelope_validated", "settled_evidence_present", "coreguard_pure_receipt_verified", "finality_depth_meets_minimum", "authorization_binding_present"],
    };
  }

  // response.verdict === "rejected"
  if (!evidenceSupplied) {
    return {
      ...base,
      verdict: "AGREES_REJECTED",
      reason: "external_rejected_without_evidence_block",
      checks: ["envelope_validated", "external_verdict_rejected", "returned_evidence_absent"],
      note: "the rejected payload carried no evidence block, so the rejection was recorded as the external verdict and not independently re-derived here",
    };
  }
  const checked = crossCheckEvidence({ request, chainId: reqCheck.chainId, evidence: response.evidence, minConfirmations, expectedTokenAddress });
  const common = {
    ...base,
    evidenceSupplied: true,
    rederived: Boolean(checked.cross),
    tokenPinned: checked.tokenPinned,
    crossVerdict: checked.cross ? checked.cross.verdict : "NOT_ASSESSED",
    crossIssues: [...new Set(checked.issues)],
    network: request.network,
    chainId: reqCheck.chainId,
    transaction: checked.built.meta ? checked.built.meta.transaction : lower(request.transaction),
    payer: checked.cross ? checked.cross.payer : null,
    amountBaseUnits: checked.cross ? checked.cross.amountBaseUnits : null,
    tokenAddress: checked.cross ? checked.cross.tokenAddress : null,
    finality: checked.cross ? checked.cross.finality : null,
    blockNumber: checked.built.meta ? checked.built.meta.blockNumber : null,
    blockHash: checked.built.meta ? checked.built.meta.blockHash : null,
    finalizedHeight: checked.built.meta ? checked.built.meta.finalizedHeight : null,
  };
  if (!checked.cross) {
    return { ...common, verdict: "CONTRADICTORY", reason: "rejected_evidence_malformed", issues: checked.issues, checks: ["envelope_validated", "external_verdict_rejected", "evidence_shape_invalid"] };
  }
  if (checked.issues.length === 0 && checked.cross.verdict === "VERIFIED") {
    return { ...common, verdict: "CONTRADICTORY", reason: "rejected_but_returned_evidence_matches_request", issues: [], checks: ["envelope_validated", "external_verdict_rejected", "coreguard_pure_receipt_accepted_evidence"] };
  }
  return {
    ...common,
    verdict: "AGREES_REJECTED",
    reason: "external_rejected_and_returned_evidence_does_not_satisfy_request",
    issues: [],
    checks: ["envelope_validated", "external_verdict_rejected", "coreguard_pure_receipt_rejected_evidence"],
  };
}
