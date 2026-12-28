#!/usr/bin/env node
/**
 * Regenerate spec/x402-replay-key-v0.3.json from the v0.3 evaluator.
 * Keeps the 23 seller fingerprint rows by wrapping the frozen v0.2 grader,
 * replaces the bcn-pay audit rows with the corrected pending mapping, and
 * adds synthetic audit hash-chain rows implementing bcnpay.py at 1892901.
 * Run: node scripts/build-x402-replay-key-v03-packet.mjs
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUDIT_LIFECYCLE_EVENTS,
  AUDIT_PATH_EVENTS,
  AUDIT_SCOPE,
  BOUNDARY,
  IDENTITY_MODES,
  PACKET_ID,
  PRECEDENCE,
  RULES,
  SELLER_SCOPE,
  SPEC,
  VERIFICATIONS,
  ZERO64,
  auditHash,
  evaluateReplayKeyV03,
} from "../packages/x402/replay-key-v03.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const OUT = join(REPO, "spec", "x402-replay-key-v0.3.json");
const V02 = JSON.parse(readFileSync(join(REPO, "spec", "x402-replay-key-v0.2.json"), "utf8"));
const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
const iso = (sec) => new Date(Date.UTC(2026, 11, 28, 12, 0, 0) + sec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

function chain(fieldsList) {
  let prev = ZERO64;
  return fieldsList.map((fields, idx) => {
    const rec = {
      time: fields.time ?? iso(idx),
      event: fields.event,
    };
    for (const [k, v] of Object.entries(fields)) {
      if (k === "time" || k === "event") continue;
      rec[k] = v;
    }
    if (!Object.prototype.hasOwnProperty.call(fields, "prev")) rec.prev = prev;
    rec.h = auditHash(rec);
    prev = rec.h;
    return rec;
  });
}

function spacedLine(rec, keysOrder) {
  const keys = keysOrder ?? Object.keys(rec).reverse();
  return "{" + keys.map((k) => JSON.stringify(k) + ": " + JSON.stringify(rec[k])).join(", ") + "}";
}

function rawLog(records) {
  return records.map((r) => spacedLine(r)).join("\n") + "\n";
}

const pendingFields = (extra = {}) => ({
  time: "2026-12-28T12:00:00Z",
  event: "pending",
  id: "p_audit_0001",
  address: "bc1qexampleaddress",
  amount: "1200",
  why: "amount above 5 BCN",
  reason: "awaiting_owner",
  ...extra,
});
const refusedFields = (extra = {}) => ({
  time: "2026-12-28T12:00:01Z",
  event: "refused",
  id: "p_audit_0002",
  address: "bc1qexampleaddress",
  amount: "1200",
  why: "policy_check",
  reason: "owner_limit",
  ...extra,
});
const sentFields = (extra = {}) => ({
  time: "2026-12-28T12:00:02Z",
  event: "sent",
  id: "p_audit_0001",
  address: "bc1qexampleaddress",
  amount: "1200",
  fee: "10",
  tx: "tx_sent_0002",
  by: "rules",
  ...extra,
});
const failedUnknownFields = (extra = {}) => ({
  time: "2026-12-28T12:00:03Z",
  event: "failed",
  id: "p_audit_0001",
  why: "broadcast not confirmed: timeout",
  tx: "tx_unknown_0001",
  unknown: true,
  ...extra,
});
const rejectedFields = (extra = {}) => ({
  time: "2026-12-28T12:00:04Z",
  event: "rejected",
  id: "p_audit_0001",
  by: "owner",
  why: "not this one",
  ...extra,
});

const auditVector = (id, description, input) => ({
  id,
  side: "bcn_audit",
  description,
  input: { side: "bcn_audit", requestKey: "rk_local_bcn_0001", ...input },
  expected: evaluateReplayKeyV03({ side: "bcn_audit", requestKey: "rk_local_bcn_0001", ...input }),
});

const chainVector = (id, description, input) => ({
  id,
  side: "bcn_audit_chain",
  description,
  input: { side: "bcn_audit_chain", ...input },
  expected: evaluateReplayKeyV03({ side: "bcn_audit_chain", ...input }),
});

const sellerVectors = V02.vectors
  .filter((v) => v.side === "seller")
  .map((v) => ({
    id: v.id,
    side: "seller",
    description: v.description,
    input: v.input,
    expected: evaluateReplayKeyV03(v.input),
  }));

const auditVectors = [
  auditVector(
    "bcn-audit-refused-rule-refusal-frees-key",
    "Refused is pre-authorization only: the row is stored without the caller key, so a same-key retry follows ordinary rules and may create a new pending row.",
    { events: chain([refusedFields()]), probe: { kind: "pay", requestKey: "same" } },
  ),
  auditVector(
    "bcn-pending-stores-caller-key",
    "A pending row stores the caller key; the key is bound, amount not counted, session awaits owner, and the row is visible to the invoice rule.",
    { events: chain([pendingFields()]) },
  ),
  auditVector(
    "bcn-pending-same-key-returns-same-row-no-audit",
    "Same key while pending returns the same row with the same id and pending status: no send, no new row, no new audit event.",
    { events: chain([pendingFields()]), probe: { kind: "pay", requestKey: "same" } },
  ),
  auditVector(
    "bcn-pending-other-key-same-invoice-returns-same-row",
    "Another key with the same address and a non-empty Payment ID returns the same pending row through the invoice rule, not the key rule; nothing is sent.",
    {
      events: chain([pendingFields()]),
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-pending-fresh-key-no-payment-id-new-pending",
    "A fresh key with no Payment ID is not blocked by the pending row; it follows ordinary rules and may create another pending row.",
    {
      events: chain([pendingFields()]),
      probe: { kind: "pay", requestKey: "fresh", paymentId: "absent", waitingRows: 3, maxPending: 20, wouldWait: true },
    },
  ),
  auditVector(
    "bcn-pending-fresh-key-repeat-invoice-new-pending",
    "A fresh key with a non-empty Payment ID but repeat_invoice set skips the invoice rule and follows ordinary rules: another pending row is allowed.",
    {
      events: chain([pendingFields()]),
      probe: {
        kind: "pay",
        requestKey: "fresh",
        address: "same",
        paymentId: "nonempty",
        repeatInvoice: true,
        waitingRows: 3,
        maxPending: 20,
        wouldWait: true,
      },
    },
  ),
  auditVector(
    "bcn-pending-waiting-cap-refuses-new-payment",
    "The owner's max_pending cap counts waiting rows; a new payment above the cap is refused and stored without the caller key while the existing pending row is unchanged.",
    {
      events: chain([pendingFields()]),
      probe: {
        kind: "pay",
        requestKey: "fresh",
        paymentId: "absent",
        waitingRows: 20,
        maxPending: 20,
        wouldWait: true,
      },
    },
  ),
  auditVector(
    "bcn-invoice-rule-covers-sending-row",
    "The invoice rule covers a sending row too: another key with the same address and non-empty Payment ID returns the same row and sends nothing.",
    {
      events: chain([pendingFields(), failedUnknownFields()]),
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-audit-failed-unknown-true-stays-sending",
    "failed unknown=true stays sending, counted, reconcile required, key stored and bound; the invoice rule still covers the row.",
    { events: chain([pendingFields(), failedUnknownFields()]) },
  ),
  auditVector(
    "bcn-invoice-rule-covers-sent-row",
    "The invoice rule covers a sent/settled row: another key with the same address and non-empty Payment ID returns that row and sends nothing.",
    {
      events: chain([
        pendingFields(),
        sentFields(),
        {
          time: "2026-12-28T12:00:06Z",
          event: "reconciled",
          id: "p_audit_0001",
          status: "sent",
          tx: "tx_sent_0002",
          why: null,
        },
      ]),
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-audit-failed-unknown-false-wallet-code-failed-bound",
    "failed unknown=false leaves failed_bound, not counted, key stays bound; same key returns the existing failed row and sends nothing, while a fresh key may start a new payment under ordinary rules.",
    {
      events: chain([
        pendingFields(),
        { ...failedUnknownFields(), tx: "tx_failed_0003", unknown: false, why: "wallet code -5" },
      ]),
      probe: { kind: "pay", requestKey: "same" },
    },
  ),
  auditVector(
    "bcn-sending-reconciled-failed-releases-still-bound",
    "reconciled status=failed releases the amount and keeps the key bound; same key returns the failed row and sends nothing.",
    {
      events: chain([
        pendingFields(),
        failedUnknownFields(),
        {
          time: "2026-12-28T12:00:07Z",
          event: "reconciled",
          id: "p_audit_0001",
          status: "failed",
          tx: "tx_unknown_0001",
          why: "the wallet never saw this transaction: it was not broadcast",
        },
      ]),
      probe: { kind: "pay", requestKey: "same" },
    },
  ),
  auditVector(
    "bcn-rejected-key-stays-bound-same-key-returns-row",
    "After owner rejection the key stays bound to the old row: same key returns it with status rejected and sends nothing.",
    { events: chain([pendingFields(), rejectedFields()]), probe: { kind: "pay", requestKey: "same" } },
  ),
  auditVector(
    "bcn-rejected-fresh-key-same-invoice-unblocked",
    "After owner rejection the invoice rule releases the row (rejected is not pending/sending/sent): a fresh key for the same invoice follows ordinary rules and may create a new pending row.",
    {
      events: chain([pendingFields(), rejectedFields()]),
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-expired-lazy-until-next-trigger-still-pending-invoice",
    "When the approval window elapsed but no status/list/approve/fetch call happened yet, the row is still pending for the invoice rule: a fresh key with the same invoice returns the same row.",
    {
      events: chain([pendingFields()]),
      pendingProbe: { ownerWindowElapsed: true, offerLapsedEarlier: false, trigger: "none" },
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-expired-at-status-trigger-unblocks-fresh-key",
    "A status call after the approval window marks the pending row expired; its key stays bound, and a fresh key for the same invoice is no longer blocked by the invoice rule.",
    {
      events: chain([pendingFields()]),
      pendingProbe: { ownerWindowElapsed: true, offerLapsedEarlier: false, trigger: "status" },
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-x402-offer-lapse-before-approval-window",
    "An x402 pending purchase whose seller offer runs out first is marked expired at the next fetch call before the approval window; the key stays bound and a fresh key for the same invoice is unblocked.",
    {
      events: chain([pendingFields()]),
      pendingProbe: { ownerWindowElapsed: false, offerLapsedEarlier: true, trigger: "fetch" },
      probe: { kind: "pay", requestKey: "fresh", address: "same", paymentId: "nonempty", repeatInvoice: false },
    },
  ),
  auditVector(
    "bcn-pending-approve-owner-cli-allowed",
    "Only the owner CLI approves a pending row: the row moves to sending, the key stays bound, and the approved event is recorded.",
    { events: chain([pendingFields()]), probe: { kind: "approve", actor: "owner_cli" } },
  ),
  auditVector(
    "bcn-pending-approve-mcp-forbidden",
    "MCP cannot approve a pending row: actor agent_mcp is refused, the row stays pending, no new audit event, and mcpCanApproveOrReject stays false.",
    { events: chain([pendingFields()]), probe: { kind: "approve", actor: "agent_mcp" } },
  ),
  auditVector(
    "bcn-pending-reject-owner-cli-allowed",
    "Only the owner CLI rejects a pending row: the row moves to rejected, the key stays bound, and the rejected event is recorded.",
    { events: chain([pendingFields()]), probe: { kind: "reject", actor: "owner_cli" } },
  ),
  auditVector(
    "bcn-pending-reject-mcp-forbidden",
    "MCP cannot reject a pending row: actor agent_mcp is refused and the row stays pending with no new audit event.",
    { events: chain([pendingFields()]), probe: { kind: "reject", actor: "agent_mcp" } },
  ),
  auditVector(
    "bcn-pending-approve-after-window-lazy-expires-fails",
    "An owner CLI approve call first runs the lazy expiry when the approval window elapsed: the row becomes expired, approve fails, and the key stays bound.",
    {
      events: chain([pendingFields()]),
      pendingProbe: { ownerWindowElapsed: true, offerLapsedEarlier: false, trigger: "none" },
      probe: { kind: "approve", actor: "owner_cli" },
    },
  ),
  auditVector(
    "bcn-audit-noop-checks-write-no-event",
    "A no-op check writes no event: the given noopChecks count is echoed and visible new events stay zero.",
    { events: chain([pendingFields()]), noopChecks: 5 },
  ),
  auditVector(
    "bcn-audit-other-events-ignored",
    "Other log events (fetch, approval) are ignored and counted, while the path event still maps.",
    {
      events: chain([
        {
          time: "2026-12-28T11:59:58Z",
          event: "fetch",
          id: "p_audit_0001",
          url: "https://example.test/resource",
          method: "GET",
          http: 402,
        },
        {
          time: "2026-12-28T11:59:59Z",
          event: "approval",
          id: "p_audit_0001",
          by: "owner",
        },
        pendingFields(),
      ]),
    },
  ),
  auditVector(
    "bcn-audit-empty-reason-string-is-valid",
    "Published bcnpay.py allows an empty reason string on a pending audit record; the field must be present and a string, not necessarily non-empty.",
    { events: chain([pendingFields({ reason: "" })]) },
  ),
  auditVector(
    "bcn-audit-missing-reason-is-malformed",
    "A documented pending event without a reason field fails closed with AUDIT_0_PENDING_REASON_INVALID.",
    { events: chain([pendingFields({ reason: undefined })]) },
  ),
  auditVector(
    "bcn-audit-invalid-time-is-malformed",
    "A documented path event with a non-UTC time fails closed with AUDIT_0_TIME_INVALID.",
    { events: chain([pendingFields({ time: "2026-12-28 12:00:00" })]) },
  ),
  auditVector(
    "bcn-audit-numeric-amount-is-malformed",
    "Published bcnpay.py writes amounts as strings; a numeric amount fails closed with AUDIT_0_PENDING_AMOUNT_INVALID.",
    { events: chain([pendingFields({ amount: 1200 })]) },
  ),
  auditVector(
    "bcn-audit-refused-after-pending-is-malformed",
    "A refused event after a held key fails closed with AUDIT_1_REFUSED_AFTER_KEY_HELD.",
    { events: chain([pendingFields(), refusedFields()]) },
  ),
  auditVector(
    "bcn-audit-reconciled-without-sending-is-malformed",
    "reconciled without a sending/sent row fails closed with AUDIT_0_RECONCILED_WITHOUT_SENDING_RECORD.",
    {
      events: chain([
        {
          time: "2026-12-28T12:00:00Z",
          event: "reconciled",
          id: "p_audit_0001",
          status: "sent",
          tx: "tx_sent_0002",
          why: null,
        },
      ]),
    },
  ),
];

const c1 = chain([
  refusedFields({
    id: "p_chain_0001",
    address: "bc1qfirstaddress",
    amount: "1200",
    why: "policy_check",
    reason: "owner_limit",
  }),
  pendingFields({ id: "p_chain_0002", address: "bc1qsecondaddress", amount: "500" }),
]);
const c2 = chain([
  refusedFields({ id: "p_chain_0001", address: "bc1qfirstaddress", amount: "1200" }),
  pendingFields({ id: "p_chain_0002", address: "bc1qsecondaddress", amount: "500" }),
]);
const c3 = chain([
  refusedFields({ id: "p_chain_0001", address: "bc1qfirstaddress", amount: "1200" }),
  pendingFields({ id: "p_chain_0002", address: "bc1qsecondaddress", amount: "500" }),
  sentFields({ id: "p_chain_0002", address: "bc1qsecondaddress", amount: "500", tx: "tx_chain_0003" }),
]);
const chainVectors = [
  chainVector(
    "bcn-chain-valid-two-line-genesis",
    "Two valid lines verify: first prev is 64 zeros, each next prev is the previous h, h is recomputed over canonical Python json without h; stored spacing and key order are not hashed.",
    { logText: rawLog(c1) },
  ),
  chainVector(
    "bcn-chain-edited-content-detected",
    "Editing a stored field without recomputing h is detected as content does not match its hash, even though prev still matches.",
    {
      logText: rawLog(c2).replace('"amount": "500"', '"amount": "501"'),
    },
  ),
  chainVector(
    "bcn-chain-removed-line-prev-mismatch-detected",
    "Removing the first line of a three-line chain leaves line 1 with a non-genesis prev, detected as a prev mismatch.",
    {
      logText: spacedLine(c3[1]) + "\n" + spacedLine(c3[2]) + "\n",
    },
  ),
  chainVector(
    "bcn-chain-legacy-no-h-line-hashes-raw-for-next-prev",
    "A legacy JSON line without h counts as sha256 of its raw text without trailing newline for the next line's prev; verify_audit treats the legacy line as valid.",
    (() => {
      const legacyLine =
        '{"time": "2026-12-28T12:00:00Z", "event": "refused", "id": "p_legacy_0001", "address": "bc1qlegacyaddress", "amount": "1200", "why": "legacy", "reason": "older log"}';
      const next = chain([
        pendingFields({
          id: "p_chain_0003",
          address: "bc1qnextaddress",
          amount: "700",
          prev: sha256(legacyLine),
        }),
      ])[0];
      return { logText: legacyLine + "\n" + spacedLine(next) + "\n" };
    })(),
  ),
  chainVector(
    "bcn-chain-non-json-line-hashes-raw-and-reports-problem",
    "A non-JSON line reports 'not JSON' and contributes sha256 of its raw text without trailing newline as the next prev; the following chain link still verifies.",
    (() => {
      const legacyLine = "plain legacy line without json";
      const next = chain([
        pendingFields({
          id: "p_chain_0004",
          address: "bc1qnextaddress",
          amount: "700",
          prev: sha256(legacyLine),
        }),
      ])[0];
      return { logText: legacyLine + "\n" + spacedLine(next) + "\n" };
    })(),
  ),
  chainVector(
    "bcn-chain-non-ascii-ensure-ascii-false",
    "Non-ASCII characters are written raw, not escaped (ensure_ascii=False), and hashed as their UTF-8 bytes.",
    (() => {
      const recs = chain([
        refusedFields({
          id: "p_chain_unicode",
          why: "مرحبا ✅",
          reason: "café",
        }),
      ]);
      return { logText: rawLog(recs) };
    })(),
  ),
  chainVector(
    "bcn-chain-amount-string-vs-number-changed",
    "Amounts are strings in records; changing the stored amount from \"1200\" to numeric 1200 while keeping h fails the content hash check.",
    {
      logText: rawLog([c1[0]]).replace('"amount": "1200"', '"amount": 1200'),
    },
  ),
  chainVector(
    "bcn-chain-anchor-covers-prefix-only",
    "A matching notary anchor at line 1 fixes history up to that head only; line 2 after the anchor is uncovered and the chain alone proves no whole-file completeness.",
    {
      logText: rawLog(c1),
      anchors: [{ lineNumber: 1, headHex: c1[0].h }],
    },
  ),
  chainVector(
    "bcn-chain-no-anchor-does-not-prove-completeness",
    "Without any anchor the synthetic chain can be locally intact, yet it proves neither completeness nor that the whole file was not rewritten; verified and real held sequence stay false.",
    { logText: rawLog(c1) },
  ),
  chainVector(
    "bcn-chain-anchor-mismatch-detected",
    "An anchor whose head does not match the line head covers nothing: anchorMatchesLineHead is false and all records remain uncovered.",
    {
      logText: rawLog(c1),
      anchors: [{ lineNumber: 1, headHex: "f".repeat(64) }],
    },
  ),
];

const packet = {
  packetId: PACKET_ID,
  spec: SPEC,
  frozenAtUtc: "2026-12-28T01:30:00Z",
  source: {
    issue: "https://github.com/x402-foundation/x402/issues/4198",
    selliksssComment: "8122256405",
    selliksssBranch: "#4930 at e858720",
    bytecoinComment: "8123981408",
    bytecoinCorrectionComment: "8160821419",
    bytecoinCorrectionUrl:
      "https://github.com/x402-foundation/x402/issues/4198#issuecomment-8160821419",
    publishedCode: "https://github.com/bytecoinBCN-community/bcn-pay/blob/1892901/bcnpay.py",
    v01Packet: "spec/x402-replay-key-v0.1.json",
    v02Packet: "spec/x402-replay-key-v0.2.json",
    v01FrozenUntouched: true,
    v02FrozenUntouched: true,
    realHeldSequenceAvailable: false,
  },
  scope: {
    offlineOnly: true,
    noParticipantCodeRun: true,
    noSqliteOpened: true,
    noNetworkCall: true,
    bcnAuditEvidence:
      "pending mapping and audit hash formula read from published bcnpay.py at 1892901 and bytecoin comment 8160821419; no real log lines or anchors were published",
    hashChainFormulaVerifiedOnSyntheticLines: true,
    hashChainVerified: false,
    realHeldSequence: false,
  },
  identityModes: [...IDENTITY_MODES],
  verifications: [...VERIFICATIONS],
  auditPathEvents: [...AUDIT_PATH_EVENTS],
  auditLifecycleEvents: [...AUDIT_LIFECYCLE_EVENTS],
  sellerScope: { ...SELLER_SCOPE },
  auditScope: { ...AUDIT_SCOPE },
  rules: [...RULES],
  precedence: [...PRECEDENCE],
  claimBoundary: BOUNDARY,
  vectors: [...sellerVectors, ...auditVectors, ...chainVectors],
};

writeFileSync(OUT, JSON.stringify(packet, null, 2) + "\n", "utf8");
const bytes = Buffer.byteLength(JSON.stringify(packet, null, 2) + "\n", "utf8");
const digest = sha256(JSON.stringify(packet, null, 2) + "\n");
process.stdout.write(
  `wrote ${OUT}: ${packet.vectors.length} vectors (${sellerVectors.length} seller, ${auditVectors.length} audit, ${chainVectors.length} chain), ${bytes} bytes, sha256 ${digest}\n`,
);
