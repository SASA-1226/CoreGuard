#!/usr/bin/env python3
"""
x402_replay_key_v03.py -- CG-X402-REPLAY-KEY/3, packet cut v0.3, Python leg.

Mirror of packages/x402/replay-key-v03.mjs. Corrects the pending mapping and
implements the published bcn-pay audit hash chain from bcnpay.py at 1892901
and bytecoinBCN-community's comment 8160821419 on x402 issue #4198.
Deterministic, offline, stdlib only. No SQLite database, wallet, HTTP server,
replay cache, node, chain or notary call, payment or debit. VERIFIED != SAFE.

Usage:
    python3 implementations/python/x402_replay_key_v03.py --packet spec/x402-replay-key-v0.3.json
"""
import copy
import hashlib
import json
import re
import sys
from x402_replay_key_v02 import (
    IDENTITY_MODES,
    VERIFICATIONS,
    SELLER_SCOPE,
    canonical_json,
    evaluate_replay_key_v02,
)

SPEC = "CG-X402-REPLAY-KEY/3"
PACKET_ID = "x402-replay-key-v0.3"
RETRY_KEYS = ["same", "fresh"]
AUDIT_PATH_EVENTS = ["refused", "pending", "sent", "failed", "reconciled"]
AUDIT_LIFECYCLE_EVENTS = ["approved", "rejected", "expired"]
AUDIT_ALL_EVENTS = AUDIT_PATH_EVENTS + AUDIT_LIFECYCLE_EVENTS
EXPIRY_TRIGGERS = ["status", "list", "approve", "fetch"]
PROBE_KINDS = ["pay", "approve", "reject", "status", "list", "fetch"]
PROBE_ACTORS = ["agent_mcp", "owner_cli"]
ZERO64 = "0" * 64
AUDIT_SCOPE = {
    "source": "published_bcnpay_code_1892901_and_issue_4198_bytecoin_correction_8160821419",
    "eventsOnPath": "refused,pending,sent,failed,reconciled",
    "pendingLifecycleEvents": "approved,rejected,expired",
    "refusedRowStoredWithoutCallerKey": True,
    "pendingRowStoredWithCallerKey": True,
    "sameKeyReturnsSameRowNoNewSendRowAudit": True,
    "invoiceRuleStatuses": "pending,sending,sent",
    "invoiceRuleNeedsNonEmptyPaymentId": True,
    "invoiceRuleSkippedOnRepeatInvoice": True,
    "freshKeyBlockedOnlyBySameInvoice": True,
    "maxPendingCapsWaitingRows": True,
    "pendingExpiryLazyOn": "status,list,approve,fetch",
    "rejectedOrExpiredKeyStaysBound": True,
    "freshKeySameInvoiceUnblockedAfterRejectOrExpire": True,
    "ownerDecisionsCliOnlyNotMcp": True,
    "amountsAreStrings": True,
    "noopCheckWritesNoEvent": True,
    "pollCountRecoverableFromLog": False,
    "hashChainFormula": "sha256(utf8(json.dumps(record_without_h, sort_keys=True, separators=(',',':'), ensure_ascii=False)))",
    "hashChainFieldsPresent": True,
    "hashChainVerified": False,
    "realHeldSequenceAvailable": False,
    "notaryAnchorCoverage": "history_up_to_last_anchor_only",
    "postAuthorizationRefusalInBcnPay": False,
    "payerInBcnRecords": False,
}
BOUNDARY = (
    "Offline grader over caller-supplied seller requests/prior rows and caller-supplied audit-log lines. "
    "No SQLite database, wallet, HTTP server, replay cache, node, chain or notary call, payment or debit. "
    "The terms-and-route preimage is printed so it can be compared byte for byte. "
    "Payer must be the verified payer; an asserted header is ignored. "
    "The bcn-pay audit path is read from published bcnpay.py at 1892901 and the correction in comment 8160821419: "
    "pending rows store the caller key, only refused rows do not, the invoice rule covers pending/sending/sent, "
    "and pending expires lazily on the documented calls. "
    "The audit hash formula is checked over synthetic caller-supplied lines; no real log lines or anchors were published, "
    "so auditHashChainVerified and realHeldSequence remain false. VERIFIED != SAFE; PASS != SAFE."
)
SELLER_RULES = [
    "The exact #4930 e858720 terms-and-route preimage is JSON.stringify([scheme, network, asset.toLowerCase(), amount, payTo.toLowerCase(), method.toUpperCase(), path]); the preimage and its sha256 are printed on every seller row.",
    'The terms-and-route fingerprint is hashed over the exact preimage bytes; Python uses json.dumps(..., separators=(",", ":")) so both legs produce the same bytes.',
    'Amount keeps its JSON type in the preimage: "10000" and 10000 are different strings and are not coerced.',
    "EVM 0x40 payer addresses are lower-cased; any other payer encoding is compared exactly, never lower-cased.",
    "Payer in terms_route_payer modes must be the verified payer from the payment payload; an asserted header is ignored and fails closed.",
    'The seller cache key is id + "|" + method + " " + path; a different method or path is 409 request binding mismatch before identity is checked.',
    'signed_bytes mode reproduces v0.1 fingerprint sha256(signatureBytes) + ":" + sha256(body): it refuses a legitimate re-sign and replays changed terms when signature bytes and body stay the same.',
    "terms_route mode replays across a re-sign, across a second wallet and across different bodies: all are named rows, not hidden.",
    "terms_route_payer mode replays a legitimate re-sign and refuses a second wallet, but still replays a different body unless the body digest is included.",
    "terms_route_payer_body binds terms, route, payer and sha256(body) while leaving signed bytes out.",
]
SELLER_PRECEDENCE = [
    "input_invalid beats every row when mode, request, prior, policy or payer verification is malformed",
    "expired prior rows are not served; a verified request stores a new row",
    "different method or path on same id is 409 request_binding_mismatch and identityChecked false",
    "same id and route with a different selected identity is 409 identity_mismatch and serves no stored body",
    "same id, route and selected identity inside TTL replays the stored response with debitedUnits 0",
]
RULES = SELLER_RULES + [
    "A bcn-pay pending row stores the caller key; only refused rows are stored without it; every other payment row stores it.",
    "Same key while pending returns the same row (same id, status pending), sends nothing, writes no new row and writes no new audit event.",
    "Another key with the same address and a non-empty Payment ID returns the same row through the invoice rule, which covers pending, sending and sent.",
    "Another key without a Payment ID, or with repeat_invoice set, follows ordinary rules and may create another pending row; a fresh key is blocked only by the same invoice.",
    "The owner's max_pending cap counts waiting rows; a new payment above the cap is refused (refused row stored without caller key) while the existing pending row is unchanged.",
    "After owner rejection or lazy expiry the key stays bound to the old row and returns it with no send; a fresh key for the same invoice is no longer blocked because the invoice rule looks only at pending, sending and sent.",
    "Pending is marked expired at the next status, list, approve or fetch call after the approval window, or earlier for an x402 purchase if the seller's offer runs out first; until such a call it is still pending for the invoice rule.",
    "Only the owner approves or rejects, from the CLI; MCP cannot approve or reject.",
    "Audit h is sha256 over UTF-8 of Python json.dumps(record without h, sort_keys=True, separators=(',',':'), ensure_ascii=False); stored spacing and key order are not hashed, and amounts are strings.",
    "Audit prev is the previous h, 64 zeros for the first line; a non-JSON line or a line without h contributes sha256 of its raw text without trailing newline as the next prev.",
    "The chain check requires each line's prev to equal the previous h and the recomputed h to equal the stored one; a chain alone does not prove completeness or that a whole file was not rewritten.",
    "An optional notary anchor fixes history up to the last anchored head only; later lines and unanchored files are not covered, and no real log or anchor is published here.",
]
PRECEDENCE = SELLER_PRECEDENCE + [
    "in bcn audit logs, malformed documented events fail closed before any state transition or probe",
    "the stored request key is checked before the invoice rule: same key returns its own row even after rejection or expiry",
    "the invoice rule is checked only when no key row matched, a non-empty Payment ID is present, repeat_invoice is false, and row status is pending, sending or sent",
    "pending expiry runs before status, list, approve and fetch actions, never before pay or reject",
    "owner CLI check runs before approve/reject; an MCP actor can never approve or reject",
    "a lack of published real log lines or anchors keeps auditHashChainVerified and realHeldSequence false even when synthetic lines are intact",
]
TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
AMOUNT_RE = re.compile(r"^[0-9]+$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def python_style_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def audit_hash(record):
    body = {k: v for k, v in record.items() if k != "h"}
    return sha256_hex(python_style_json(body))


def is_object(v):
    return isinstance(v, dict)


def non_empty(v):
    return isinstance(v, str) and len(v) > 0


def is_nonneg_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def base_defaults():
    return {
        "spec": SPEC,
        "side": None,
        "verdict": "input_invalid",
        "reason": "input_malformed",
        "issues": [],
        "boundary": BOUNDARY,
        "keyScope": {"namespace": "one_owner_one_agent_local_db", "requestKeySentToSeller": False},
        "sellerScope": copy.deepcopy(SELLER_SCOPE),
        "auditScope": copy.deepcopy(AUDIT_SCOPE),
        "requestKey": None,
        "keyState": None,
        "keyReusable": False,
        "refusalClass": "none",
        "authorizationExists": None,
        "paymentsCreated": 0,
        "amountCountedInRollingLimit": False,
        "reconcileRequired": False,
        "transactionHash": None,
        "eventCount": 0,
        "ignoredEvents": 0,
        "retryOutcome": None,
        "newPaymentRule": "none",
        "newPaymentAllowed": False,
        "freshKeyMayStartNewPayment": False,
        "noopChecksProvided": 0,
        "noopChecksVisibleInLog": 0,
        "pollCountRecoverableFromLog": False,
        "auditHashChainFieldsPresent": False,
        "auditHashChainVerified": False,
        "realHeldSequence": False,
        "cacheMode": None,
        "identityMode": None,
        "httpStatus": None,
        "conflict": False,
        "replay": False,
        "storedResponseServed": None,
        "requestBindingChecked": False,
        "identityChecked": False,
        "fingerprintChecked": False,
        "identityMatches": None,
        "routeMatches": None,
        "termsRoutePreimage": None,
        "termsRouteFingerprint": None,
        "termsRoutePayerPreimage": None,
        "termsRoutePayerFingerprint": None,
        "signedBytesFingerprint": None,
        "bodySha256": None,
        "payerSource": None,
        "payerNormalized": None,
        "sameTermsRoute": None,
        "samePayer": None,
        "sameBody": None,
        "sameSignatureBytes": None,
        "reSignSamePayer": False,
        "secondWalletSameTerms": False,
        "differentBodySameTermsPayer": False,
        "legitimateRetryRefused": False,
        "secondWalletServedFirstBody": False,
        "storedBodyServedForDifferentBody": False,
        "differentTermsReplayed": False,
        "replayWindowSeconds": None,
        "remainingTtlSeconds": None,
        "replayExpired": False,
        "verificationRequired": False,
        "unknownTxCheckPerformed": None,
        "rowWritten": False,
        "debitedUnits": 0,
        "textIgnored": True,
        "callerKeyStored": None,
        "keyBound": None,
        "pendingVisibleToInvoiceRule": None,
        "pendingVisibleUntilNextTrigger": None,
        "lazyExpiryTriggered": False,
        "lazyExpiryTrigger": None,
        "pendingExpiryReason": None,
        "lazyExpiryEventAdded": False,
        "invoiceRuleMatched": None,
        "invoiceRuleStatuses": "pending,sending,sent",
        "sameInvoice": None,
        "repeatInvoice": None,
        "waitingRows": None,
        "maxPending": None,
        "newPaymentWouldWait": None,
        "retryRowId": None,
        "retryReturnedStatus": None,
        "retrySendsNewPayment": None,
        "retryWritesNewRow": None,
        "retryWritesNewAuditEvent": None,
        "retryRefusedReason": None,
        "freshKeyBlockedBySameInvoice": None,
        "retryStoresRefusedRowWithoutKey": None,
        "retryCreatesPendingRow": None,
        "probeKind": None,
        "decisionActor": None,
        "decisionAllowed": None,
        "decisionAuditEvent": None,
        "ownerCliOnly": True,
        "mcpCanApproveOrReject": False,
        "chainRecords": 0,
        "chainHead": None,
        "chainIntact": None,
        "chainProblems": [],
        "syntheticChainIntact": False,
        "notaryAnchored": False,
        "lastAnchor": None,
        "anchorMatchesLineHead": None,
        "anchorCoversThroughLine": None,
        "uncoveredAfterAnchor": None,
        "wholeFileCompletenessProvedByChainAlone": False,
    }


def with_v03_base(out):
    result = base_defaults()
    result.update(out)
    result["spec"] = SPEC
    result["boundary"] = BOUNDARY
    result["auditScope"] = copy.deepcopy(AUDIT_SCOPE)
    result["sellerScope"] = copy.deepcopy(SELLER_SCOPE)
    return result


def status_label(key_state):
    if key_state == "pending_owner":
        return "pending"
    if key_state == "sending":
        return "sending"
    if key_state == "sent_unsettled":
        return "sent"
    if key_state == "settled":
        return "sent"
    if key_state == "failed_bound":
        return "failed"
    if key_state == "released_failed":
        return "failed"
    if key_state == "rejected_bound":
        return "rejected"
    if key_state == "expired_bound":
        return "expired"
    return None


def audit_malformed(inp, issues, event_count):
    return with_v03_base(
        {
            "side": "bcn_audit",
            "verdict": "audit_event_malformed",
            "reason": "documented_audit_event_malformed",
            "issues": issues,
            "requestKey": inp.get("requestKey") if non_empty(inp.get("requestKey")) else None,
            "keyState": "none",
            "keyReusable": False,
            "retryOutcome": None,
            "newPaymentRule": "none",
            "eventCount": event_count,
            "ignoredEvents": 0,
            "auditHashChainFieldsPresent": False,
            "auditHashChainVerified": False,
            "syntheticChainIntact": False,
            "textIgnored": True,
        }
    )


def verify_event_objects(events):
    prev = ZERO64
    records = 0
    problems = []
    for i, ev in enumerate(events):
        if not isinstance(ev, dict):
            problems.append("line " + str(i + 1) + ": not JSON")
            prev = sha256_hex(python_style_json(ev))
            records += 1
            continue
        records += 1
        if "h" not in ev:
            prev = sha256_hex(python_style_json(ev))
            continue
        if ev.get("prev") != prev:
            problems.append("line " + str(i + 1) + ": 'prev' does not match the line before (deleted or moved lines)")
        try:
            recomputed = audit_hash(ev)
        except Exception:
            recomputed = None
        if recomputed != ev.get("h"):
            problems.append("line " + str(i + 1) + ": content does not match its hash (edited)")
        prev = ev.get("h") if isinstance(ev.get("h"), str) else prev
    return {"records": records, "head": prev, "intact": not problems, "problems": problems[:20]}


def string_amount(v):
    return non_empty(v) and bool(AMOUNT_RE.fullmatch(v))


def evaluate_bcn_audit(inp):
    issues = []
    if not non_empty(inp.get("requestKey")):
        issues.append("REQUEST_KEY_INVALID")
    if not isinstance(inp.get("events"), list):
        issues.append("EVENTS_NOT_ARRAY")
    noop_checks = 0
    if "noopChecks" in inp and inp.get("noopChecks") is not None:
        if not is_nonneg_int(inp.get("noopChecks")):
            issues.append("NOOP_CHECKS_INVALID")
        else:
            noop_checks = inp["noopChecks"]
    probe = inp.get("probe") if isinstance(inp.get("probe"), dict) else None
    if "probe" in inp and inp.get("probe") is not None and not isinstance(inp.get("probe"), dict):
        issues.append("PROBE_NOT_OBJECT")
    pending_probe = inp.get("pendingProbe") if isinstance(inp.get("pendingProbe"), dict) else None
    if "pendingProbe" in inp and inp.get("pendingProbe") is not None and not isinstance(inp.get("pendingProbe"), dict):
        issues.append("PENDING_PROBE_NOT_OBJECT")
    pr = probe or {}
    pp = pending_probe or {}
    if probe is not None:
        if pr.get("kind") not in PROBE_KINDS:
            issues.append("PROBE_KIND_INVALID")
        if pr.get("kind") == "pay" and pr.get("requestKey") not in RETRY_KEYS:
            issues.append("PROBE_REQUEST_KEY_INVALID")
        if "actor" in pr and pr.get("actor") not in PROBE_ACTORS:
            issues.append("PROBE_ACTOR_INVALID")
        if "address" in pr and pr.get("address") not in ("same", "different"):
            issues.append("PROBE_ADDRESS_INVALID")
        if "paymentId" in pr and pr.get("paymentId") not in ("nonempty", "absent"):
            issues.append("PROBE_PAYMENT_ID_INVALID")
        if "repeatInvoice" in pr and not isinstance(pr.get("repeatInvoice"), bool):
            issues.append("PROBE_REPEAT_INVOICE_INVALID")
        if "waitingRows" in pr and not is_nonneg_int(pr.get("waitingRows")):
            issues.append("PROBE_WAITING_ROWS_INVALID")
        if "maxPending" in pr and not is_nonneg_int(pr.get("maxPending")):
            issues.append("PROBE_MAX_PENDING_INVALID")
        if "wouldWait" in pr and not isinstance(pr.get("wouldWait"), bool):
            issues.append("PROBE_WOULD_WAIT_INVALID")
    if pending_probe is not None:
        if "ownerWindowElapsed" in pp and not isinstance(pp.get("ownerWindowElapsed"), bool):
            issues.append("PENDING_PROBE_WINDOW_INVALID")
        if "offerLapsedEarlier" in pp and not isinstance(pp.get("offerLapsedEarlier"), bool):
            issues.append("PENDING_PROBE_OFFER_INVALID")
        if "trigger" in pp and pp.get("trigger") not in ["none"] + EXPIRY_TRIGGERS:
            issues.append("PENDING_PROBE_TRIGGER_INVALID")
    if issues:
        out = base_defaults()
        out.update(
            {
                "side": "bcn_audit",
                "verdict": "input_invalid",
                "reason": "input_malformed",
                "issues": issues,
                "requestKey": inp.get("requestKey") if non_empty(inp.get("requestKey")) else None,
                "keyState": "none",
            }
        )
        return with_v03_base(out)
    events = inp["events"]
    event_issues = []

    def need_text(ev, field, tag):
        if not non_empty(ev.get(field)):
            event_issues.append(tag + "_" + field.upper() + "_INVALID")

    for i, ev in enumerate(events):
        if not is_object(ev):
            event_issues.append("AUDIT_" + str(i) + "_NOT_OBJECT")
            continue
        if not non_empty(ev.get("event")):
            event_issues.append("AUDIT_" + str(i) + "_EVENT_INVALID")
            continue
        if ev.get("event") not in AUDIT_ALL_EVENTS:
            continue
        tag = "AUDIT_" + str(i) + "_" + ev["event"].upper()
        if not isinstance(ev.get("time"), str) or not TIME_RE.fullmatch(ev["time"]):
            event_issues.append("AUDIT_" + str(i) + "_TIME_INVALID")
        if not isinstance(ev.get("prev"), str):
            event_issues.append("AUDIT_" + str(i) + "_PREV_INVALID")
        if not non_empty(ev.get("h")):
            event_issues.append("AUDIT_" + str(i) + "_HASH_INVALID")
        need_text(ev, "id", tag)
        kind = ev["event"]
        if kind in ("refused", "pending"):
            need_text(ev, "address", tag)
            need_text(ev, "why", tag)
            if "reason" not in ev or not isinstance(ev.get("reason"), str):
                event_issues.append(tag + "_REASON_INVALID")
            if not string_amount(ev.get("amount")):
                event_issues.append(tag + "_AMOUNT_INVALID")
        elif kind == "sent":
            need_text(ev, "address", tag)
            need_text(ev, "tx", tag)
            need_text(ev, "by", tag)
            if not string_amount(ev.get("amount")):
                event_issues.append(tag + "_AMOUNT_INVALID")
            if not string_amount(ev.get("fee")):
                event_issues.append(tag + "_FEE_INVALID")
        elif kind == "failed":
            need_text(ev, "why", tag)
            if not isinstance(ev.get("unknown"), bool):
                event_issues.append(tag + "_UNKNOWN_INVALID")
            if "tx" not in ev or not (ev.get("tx") is None or non_empty(ev.get("tx"))):
                event_issues.append(tag + "_TX_INVALID")
        elif kind == "reconciled":
            if "why" not in ev or not (ev.get("why") is None or isinstance(ev.get("why"), str)):
                event_issues.append(tag + "_WHY_INVALID")
            if ev.get("status") == "failed" and not non_empty(ev.get("why")):
                event_issues.append(tag + "_WHY_INVALID")
            if ev.get("status") not in ("sent", "failed"):
                event_issues.append(tag + "_STATUS_INVALID")
            if "tx" not in ev or not (ev.get("tx") is None or non_empty(ev.get("tx"))):
                event_issues.append(tag + "_TX_INVALID")
        elif kind == "approved":
            if ev.get("by") != "owner":
                event_issues.append(tag + "_BY_NOT_OWNER_CLI")
        elif kind == "rejected":
            if ev.get("by") != "owner":
                event_issues.append(tag + "_BY_NOT_OWNER_CLI")
            if "why" not in ev or not isinstance(ev.get("why"), str):
                event_issues.append(tag + "_WHY_INVALID")
        elif kind == "expired":
            if "why" in ev and not (ev.get("why") is None or isinstance(ev.get("why"), str)):
                event_issues.append(tag + "_WHY_INVALID")
    if event_issues:
        return audit_malformed(inp, event_issues, len(events))

    chain = verify_event_objects(events)
    st = {
        "keyState": "free",
        "callerKeyStored": False,
        "keyBound": False,
        "visible": False,
        "refusalClass": "none",
        "authorizationExists": None,
        "paymentsCreated": 0,
        "amountCounted": False,
        "reconcileRequired": False,
        "transactionHash": None,
        "reason": "key_free_no_payment",
        "ignoredEvents": 0,
        "pathEventCount": 0,
        "rowId": None,
    }
    for i, ev in enumerate(events):
        kind = ev["event"]
        if kind not in AUDIT_ALL_EVENTS:
            st["ignoredEvents"] += 1
            continue
        st["pathEventCount"] += 1
        if kind == "refused":
            if st["keyState"] != "free":
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_REFUSED_AFTER_KEY_HELD"], len(events))
            st.update(
                {
                    "keyState": "free",
                    "callerKeyStored": False,
                    "keyBound": False,
                    "visible": False,
                    "refusalClass": "pre_authorization",
                    "authorizationExists": False,
                    "paymentsCreated": 0,
                    "amountCounted": False,
                    "reconcileRequired": False,
                    "rowId": ev.get("id"),
                    "reason": "pre_authorization_refusal_row_stored_without_caller_key",
                }
            )
        elif kind == "pending":
            if st["keyState"] != "free":
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_PENDING_ON_NON_FREE_KEY"], len(events))
            st.update(
                {
                    "keyState": "pending_owner",
                    "callerKeyStored": True,
                    "keyBound": True,
                    "visible": True,
                    "authorizationExists": None,
                    "paymentsCreated": 1,
                    "amountCounted": False,
                    "reconcileRequired": False,
                    "rowId": ev.get("id"),
                    "reason": "pending_row_stores_caller_key_awaits_owner",
                }
            )
        elif kind == "approved":
            if st["keyState"] != "pending_owner":
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_APPROVED_WITHOUT_PENDING"], len(events))
            st.update(
                {
                    "keyState": "sending",
                    "callerKeyStored": True,
                    "keyBound": True,
                    "visible": True,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "amountCounted": True,
                    "reconcileRequired": False,
                    "reason": "owner_cli_approved_row_now_sending",
                }
            )
        elif kind == "rejected":
            if st["keyState"] != "pending_owner":
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_REJECTED_WITHOUT_PENDING"], len(events))
            st.update(
                {
                    "keyState": "rejected_bound",
                    "callerKeyStored": True,
                    "keyBound": True,
                    "visible": False,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "amountCounted": False,
                    "reconcileRequired": False,
                    "reason": "owner_rejected_key_stays_bound_invoice_rule_released",
                }
            )
        elif kind == "expired":
            if st["keyState"] != "pending_owner":
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_EXPIRED_WITHOUT_PENDING"], len(events))
            st.update(
                {
                    "keyState": "expired_bound",
                    "callerKeyStored": True,
                    "keyBound": True,
                    "visible": False,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "amountCounted": False,
                    "reconcileRequired": False,
                    "reason": (
                        "x402_offer_expired_before_approval_key_stays_bound"
                        if ev.get("why") == "x402 offer expired before approval"
                        else "pending_expired_key_stays_bound_invoice_rule_released"
                    ),
                }
            )
        elif kind == "sent":
            if st["keyState"] not in ("free", "pending_owner", "sending"):
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_SENT_WITHOUT_PENDING_OR_FREE_KEY"], len(events))
            st.update(
                {
                    "keyState": "sent_unsettled",
                    "callerKeyStored": True,
                    "keyBound": True,
                    "visible": True,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "amountCounted": True,
                    "reconcileRequired": True,
                    "transactionHash": ev.get("tx"),
                    "rowId": ev.get("id"),
                    "reason": "sent_broadcast_unsettled_counted",
                }
            )
        elif kind == "failed":
            if st["keyState"] not in ("free", "pending_owner", "sending", "sent_unsettled"):
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_FAILED_ON_INVALID_KEY_STATE"], len(events))
            st.update(
                {
                    "callerKeyStored": True,
                    "keyBound": True,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "rowId": ev.get("id"),
                }
            )
            if ev.get("unknown") is True:
                st.update(
                    {
                        "keyState": "sending",
                        "visible": True,
                        "amountCounted": True,
                        "reconcileRequired": True,
                        "transactionHash": ev.get("tx") if "tx" in ev else None,
                        "reason": "failed_unknown_true_stays_sending_counted",
                    }
                )
            else:
                st.update(
                    {
                        "keyState": "failed_bound",
                        "visible": False,
                        "amountCounted": False,
                        "reconcileRequired": False,
                        "transactionHash": ev.get("tx") if "tx" in ev else None,
                        "reason": "failed_unknown_false_key_stays_bound",
                    }
                )
        elif kind == "reconciled":
            if st["keyState"] not in ("sending", "sent_unsettled"):
                return audit_malformed(inp, ["AUDIT_" + str(i) + "_RECONCILED_WITHOUT_SENDING_RECORD"], len(events))
            st.update(
                {
                    "callerKeyStored": True,
                    "keyBound": True,
                    "authorizationExists": True,
                    "paymentsCreated": 1,
                    "transactionHash": ev.get("tx") if "tx" in ev else None,
                    "rowId": ev.get("id"),
                }
            )
            if ev.get("status") == "sent":
                st.update(
                    {
                        "keyState": "settled",
                        "visible": True,
                        "amountCounted": True,
                        "reconcileRequired": False,
                        "reason": "reconciled_sent_settled",
                    }
                )
            else:
                st.update(
                    {
                        "keyState": "released_failed",
                        "visible": False,
                        "amountCounted": False,
                        "reconcileRequired": False,
                        "reason": "reconciled_failed_released_key_stays_bound",
                    }
                )

    lazy_expiry_triggered = False
    lazy_expiry_trigger = None
    pending_expiry_reason = None
    lazy_expiry_event_added = False
    pending_visible_until_next_trigger = False
    owner_window_elapsed = pp.get("ownerWindowElapsed") is True
    offer_lapsed_earlier = pp.get("offerLapsedEarlier") is True

    def expire_pending(trigger):
        nonlocal lazy_expiry_triggered, lazy_expiry_trigger, lazy_expiry_event_added, pending_visible_until_next_trigger, pending_expiry_reason
        st.update(
            {
                "keyState": "expired_bound",
                "callerKeyStored": True,
                "keyBound": True,
                "visible": False,
                "authorizationExists": True,
                "paymentsCreated": 1,
                "amountCounted": False,
                "reconcileRequired": False,
            }
        )
        lazy_expiry_triggered = True
        lazy_expiry_trigger = trigger
        lazy_expiry_event_added = True
        pending_visible_until_next_trigger = False
        pending_expiry_reason = (
            "x402_offer_expired_before_approval" if offer_lapsed_earlier else "approval_window_elapsed_lazy_expiry"
        )
        st["reason"] = (
            "x402_offer_expired_before_approval_key_stays_bound"
            if offer_lapsed_earlier
            else "pending_expired_key_stays_bound_invoice_rule_released"
        )

    pending_elapsed = owner_window_elapsed or offer_lapsed_earlier
    if st["keyState"] == "pending_owner" and pending_elapsed:
        trigger = pp.get("trigger") if "trigger" in pp else "none"
        if trigger in EXPIRY_TRIGGERS:
            expire_pending(trigger)
        else:
            pending_visible_until_next_trigger = True
            pending_expiry_reason = (
                "x402_offer_lapsed_waiting_for_status_list_approve_fetch_call"
                if offer_lapsed_earlier
                else "approval_window_elapsed_waiting_for_status_list_approve_fetch_call"
            )
            st["reason"] = pending_expiry_reason

    retry_outcome = None
    new_payment_allowed = False
    new_payment_rule = "none"
    retry_row_id = None
    retry_returned_status = None
    retry_sends_new_payment = None
    retry_writes_new_row = None
    retry_writes_new_audit_event = None
    retry_refused_reason = None
    fresh_key_blocked_by_same_invoice = None
    retry_stores_refused_row_without_key = None
    retry_creates_pending_row = None
    invoice_rule_matched = None
    same_invoice = None
    repeat_invoice = None
    waiting_rows = None
    max_pending = None
    new_payment_would_wait = None
    probe_kind = None
    decision_actor = None
    decision_allowed = None
    decision_audit_event = None

    valid_state = st["keyState"] != "none"
    key_reusable = st["keyState"] == "free"
    fresh_may_start = valid_state
    if key_reusable:
        new_payment_rule = "same_key_allowed"
    elif valid_state:
        new_payment_rule = "fresh_key_required"

    if probe is not None:
        probe_kind = pr.get("kind")
        decision_actor = pr.get("actor") if "actor" in pr else "agent_mcp"
        repeat_invoice = pr.get("repeatInvoice") is True
        waiting_rows = pr.get("waitingRows") if "waitingRows" in pr else 0
        max_pending = pr.get("maxPending") if "maxPending" in pr else 20
        address_matches = "address" not in pr or pr.get("address") == "same"
        has_payment_id = pr.get("paymentId") == "nonempty"
        would_wait = pr.get("wouldWait") is not False
        new_payment_would_wait = would_wait
        if probe_kind in ("approve", "reject"):
            if decision_actor != "owner_cli":
                decision_allowed = False
                retry_outcome = (
                    "mcp_cannot_approve_owner_cli_only"
                    if probe_kind == "approve"
                    else "mcp_cannot_reject_owner_cli_only"
                )
            elif probe_kind == "approve":
                if st["keyState"] == "pending_owner" and pending_elapsed:
                    expire_pending("approve")
                if st["keyState"] == "pending_owner":
                    st.update(
                        {
                            "keyState": "sending",
                            "callerKeyStored": True,
                            "keyBound": True,
                            "visible": True,
                            "authorizationExists": True,
                            "paymentsCreated": 1,
                            "amountCounted": True,
                            "reconcileRequired": False,
                            "reason": "owner_cli_approved_row_now_sending",
                        }
                    )
                    decision_allowed = True
                    decision_audit_event = "approved"
                    retry_outcome = "owner_cli_approved_now_sending"
                elif lazy_expiry_triggered:
                    decision_allowed = False
                    retry_outcome = "approve_failed_after_lazy_expiry"
                else:
                    decision_allowed = False
                    retry_outcome = "approve_failed_not_pending"
            elif st["keyState"] == "pending_owner":
                st.update(
                    {
                        "keyState": "rejected_bound",
                        "callerKeyStored": True,
                        "keyBound": True,
                        "visible": False,
                        "authorizationExists": True,
                        "paymentsCreated": 1,
                        "amountCounted": False,
                        "reconcileRequired": False,
                        "reason": "owner_rejected_key_stays_bound_invoice_rule_released",
                    }
                )
                decision_allowed = True
                decision_audit_event = "rejected"
                retry_outcome = "owner_cli_rejected_key_stays_bound"
            else:
                decision_allowed = False
                retry_outcome = "reject_failed_not_pending"
        elif probe_kind in ("status", "list", "fetch"):
            if st["keyState"] == "pending_owner" and pending_elapsed:
                expire_pending(probe_kind)
            retry_outcome = (
                probe_kind + "_call_lazy_expired_pending"
                if lazy_expiry_triggered
                else probe_kind + "_call_no_pending_change"
            )
        elif probe_kind == "pay":
            same_key = pr.get("requestKey") == "same"
            same_invoice = address_matches and has_payment_id and not repeat_invoice
            if same_key and st["keyBound"] and st["rowId"] is not None:
                retry_outcome = "same_key_returns_existing_row_no_send_no_audit"
                retry_row_id = st["rowId"]
                retry_returned_status = status_label(st["keyState"])
                retry_sends_new_payment = False
                retry_writes_new_row = False
                retry_writes_new_audit_event = False
                new_payment_allowed = False
                invoice_rule_matched = False
                fresh_key_blocked_by_same_invoice = False
            elif (
                not same_key
                and st["visible"]
                and address_matches
                and has_payment_id
                and not repeat_invoice
            ):
                invoice_rule_matched = True
                fresh_key_blocked_by_same_invoice = True
                retry_outcome = "fresh_key_same_invoice_returns_existing_row_no_send_no_audit"
                retry_row_id = st["rowId"]
                retry_returned_status = status_label(st["keyState"])
                retry_sends_new_payment = False
                retry_writes_new_row = False
                retry_writes_new_audit_event = False
                new_payment_allowed = False
            else:
                invoice_rule_matched = False
                fresh_key_blocked_by_same_invoice = False
                if would_wait and waiting_rows >= max_pending:
                    retry_outcome = "waiting_cap_refuses_new_payment"
                    retry_refused_reason = "max_pending_waiting_cap"
                    new_payment_allowed = False
                    retry_sends_new_payment = False
                    retry_creates_pending_row = False
                    retry_writes_new_row = True
                    retry_stores_refused_row_without_key = True
                    retry_writes_new_audit_event = True
                elif would_wait:
                    retry_outcome = "new_pending_row_under_ordinary_rules"
                    new_payment_allowed = True
                    retry_sends_new_payment = False
                    retry_creates_pending_row = True
                    retry_writes_new_row = True
                    retry_writes_new_audit_event = True
                else:
                    retry_outcome = "new_payment_ordinary_rules_immediate_sending"
                    new_payment_allowed = True
                    retry_sends_new_payment = True
                    retry_creates_pending_row = False
                    retry_writes_new_row = True
                    retry_writes_new_audit_event = True

    out = base_defaults()
    out.update(
        {
            "side": "bcn_audit",
            "verdict": st["keyState"],
            "reason": st["reason"],
            "issues": [],
            "requestKey": inp.get("requestKey"),
            "keyState": st["keyState"],
            "keyReusable": key_reusable,
            "refusalClass": st["refusalClass"],
            "authorizationExists": st["authorizationExists"],
            "paymentsCreated": st["paymentsCreated"],
            "amountCountedInRollingLimit": st["amountCounted"],
            "reconcileRequired": st["reconcileRequired"],
            "transactionHash": st["transactionHash"],
            "eventCount": st["pathEventCount"],
            "ignoredEvents": st["ignoredEvents"],
            "retryOutcome": retry_outcome,
            "newPaymentRule": new_payment_rule,
            "newPaymentAllowed": new_payment_allowed,
            "freshKeyMayStartNewPayment": fresh_may_start,
            "noopChecksProvided": noop_checks,
            "noopChecksVisibleInLog": 0,
            "pollCountRecoverableFromLog": False,
            "auditHashChainFieldsPresent": True,
            "auditHashChainVerified": False,
            "realHeldSequence": False,
            "callerKeyStored": st["callerKeyStored"],
            "keyBound": st["keyBound"],
            "pendingVisibleToInvoiceRule": st["visible"],
            "pendingVisibleUntilNextTrigger": pending_visible_until_next_trigger,
            "lazyExpiryTriggered": lazy_expiry_triggered,
            "lazyExpiryTrigger": lazy_expiry_trigger if lazy_expiry_triggered else None,
            "pendingExpiryReason": pending_expiry_reason,
            "lazyExpiryEventAdded": lazy_expiry_event_added,
            "invoiceRuleMatched": invoice_rule_matched,
            "sameInvoice": same_invoice,
            "repeatInvoice": repeat_invoice,
            "waitingRows": waiting_rows,
            "maxPending": max_pending,
            "newPaymentWouldWait": new_payment_would_wait,
            "retryRowId": retry_row_id,
            "retryReturnedStatus": retry_returned_status,
            "retrySendsNewPayment": retry_sends_new_payment,
            "retryWritesNewRow": retry_writes_new_row,
            "retryWritesNewAuditEvent": retry_writes_new_audit_event,
            "retryRefusedReason": retry_refused_reason,
            "freshKeyBlockedBySameInvoice": fresh_key_blocked_by_same_invoice,
            "retryStoresRefusedRowWithoutKey": retry_stores_refused_row_without_key,
            "retryCreatesPendingRow": retry_creates_pending_row,
            "probeKind": probe_kind,
            "decisionActor": decision_actor,
            "decisionAllowed": decision_allowed,
            "decisionAuditEvent": decision_audit_event,
            "ownerCliOnly": True,
            "mcpCanApproveOrReject": False,
            "chainRecords": chain["records"],
            "chainHead": chain["head"],
            "chainIntact": chain["intact"],
            "chainProblems": chain["problems"],
            "syntheticChainIntact": chain["intact"],
        }
    )
    return with_v03_base(out)


def evaluate_bcn_chain(inp):
    issues = []
    if not isinstance(inp.get("logText"), str):
        issues.append("LOG_TEXT_INVALID")
    anchors = []
    if "anchors" in inp and inp.get("anchors") is not None:
        if not isinstance(inp.get("anchors"), list):
            issues.append("ANCHORS_NOT_ARRAY")
        else:
            for i, a in enumerate(inp["anchors"]):
                if (
                    not isinstance(a, dict)
                    or not is_nonneg_int(a.get("lineNumber"))
                    or a.get("lineNumber") < 1
                    or not isinstance(a.get("headHex"), str)
                    or not HASH_RE.fullmatch(a.get("headHex"))
                ):
                    issues.append("ANCHOR_" + str(i) + "_INVALID")
            anchors = inp["anchors"]
    if issues:
        out = base_defaults()
        out.update(
            {
                "side": "bcn_audit_chain",
                "verdict": "input_invalid",
                "reason": "input_malformed",
                "issues": issues,
                "auditHashChainFieldsPresent": False,
            }
        )
        return with_v03_base(out)
    normalized_text = inp["logText"].replace("\r\n", "\n")
    raw_lines = normalized_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    prev = ZERO64
    records = 0
    problems = []
    line_heads = {}
    record_lines = []
    for idx, line in enumerate(raw_lines):
        line_no = idx + 1
        if line.strip() == "":
            continue
        records += 1
        record_lines.append(line_no)
        try:
            rec = json.loads(line)
        except ValueError:
            problems.append("line " + str(line_no) + ": not JSON")
            prev = sha256_hex(line)
            line_heads[line_no] = prev
            continue
        if not isinstance(rec, dict):
            prev = sha256_hex(line)
            line_heads[line_no] = prev
            continue
        if "h" not in rec:
            prev = sha256_hex(line)
            line_heads[line_no] = prev
            continue
        if rec.get("prev") != prev:
            problems.append("line " + str(line_no) + ": 'prev' does not match the line before (deleted or moved lines)")
        try:
            recomputed = audit_hash(rec)
        except Exception:
            recomputed = None
        if recomputed != rec.get("h"):
            problems.append("line " + str(line_no) + ": content does not match its hash (edited)")
        prev = rec.get("h") if isinstance(rec.get("h"), str) else prev
        line_heads[line_no] = prev
    sorted_anchors = sorted(anchors, key=lambda a: a["lineNumber"])
    last_anchor = sorted_anchors[-1] if sorted_anchors else None
    anchor_matches_line_head = None
    anchor_covers_through_line = None
    uncovered_after_anchor = None
    if last_anchor is not None:
        head_at_line = line_heads.get(last_anchor["lineNumber"])
        anchor_matches_line_head = head_at_line is not None and head_at_line == last_anchor["headHex"]
        if anchor_matches_line_head:
            anchor_covers_through_line = last_anchor["lineNumber"]
            uncovered_after_anchor = sum(1 for n in record_lines if n > last_anchor["lineNumber"])
        else:
            anchor_covers_through_line = None
            uncovered_after_anchor = records
    intact = not problems
    out = base_defaults()
    out.update(
        {
            "side": "bcn_audit_chain",
            "verdict": "chain_intact" if intact else "chain_broken",
            "reason": "caller_supplied_synthetic_chain_checked",
            "issues": [],
            "auditHashChainFieldsPresent": True,
            "auditHashChainVerified": False,
            "realHeldSequence": False,
            "chainRecords": records,
            "chainHead": prev,
            "chainIntact": intact,
            "chainProblems": problems[:20],
            "syntheticChainIntact": intact,
            "notaryAnchored": len(anchors) > 0,
            "lastAnchor": last_anchor,
            "anchorMatchesLineHead": anchor_matches_line_head,
            "anchorCoversThroughLine": anchor_covers_through_line,
            "uncoveredAfterAnchor": uncovered_after_anchor,
            "wholeFileCompletenessProvedByChainAlone": False,
        }
    )
    return with_v03_base(out)


def evaluate_replay_key_v03(inp=None):
    if inp is None:
        inp = {}
    if not is_object(inp):
        out = base_defaults()
        out.update(
            {
                "verdict": "input_invalid",
                "reason": "input_malformed",
                "issues": ["INPUT_NOT_OBJECT"],
                "keyState": "none",
            }
        )
        return with_v03_base(out)
    if inp.get("side") == "seller":
        return with_v03_base(evaluate_replay_key_v02(inp))
    if inp.get("side") == "bcn_audit":
        return evaluate_bcn_audit(inp)
    if inp.get("side") == "bcn_audit_chain":
        return evaluate_bcn_chain(inp)
    out = base_defaults()
    out.update(
        {
            "verdict": "input_invalid",
            "reason": "side_invalid",
            "issues": ["SIDE_INVALID"],
            "keyState": "none",
        }
    )
    return with_v03_base(out)


def count_by(values):
    out = {}
    for v in values:
        if isinstance(v, str):
            out[v] = out.get(v, 0) + 1
    return out


def branch_summary(report):
    results = [c.get("result", {}) for c in report.get("cases", [])]
    sellers = [r for r in results if r.get("side") == "seller"]
    audits = [r for r in results if r.get("side") == "bcn_audit"]
    chains = [r for r in results if r.get("side") == "bcn_audit_chain"]
    defect_rows = sum(
        1
        for r in sellers
        if r.get("secondWalletServedFirstBody")
        or r.get("storedBodyServedForDifferentBody")
        or r.get("differentTermsReplayed")
    )
    return {
        "rows": len(results),
        "sellerRows": len(sellers),
        "bcnRows": len(audits),
        "bcnChainRows": len(chains),
        "rowsByVerdict": count_by([r.get("verdict") for r in results]),
        "sellerIdentityModes": count_by([r.get("identityMode") for r in sellers]),
        "sellerReplayHits": sum(1 for r in sellers if r.get("replay") is True),
        "sellerConflicts409": sum(1 for r in sellers if r.get("httpStatus") == 409),
        "sellerInputInvalid": sum(1 for r in sellers if r.get("verdict") == "input_invalid"),
        "sellerDefectRows": defect_rows,
        "secondWalletServedFirstBody": sum(1 for r in sellers if r.get("secondWalletServedFirstBody") is True),
        "storedBodyServedForDifferentBody": sum(1 for r in sellers if r.get("storedBodyServedForDifferentBody") is True),
        "differentTermsReplayed": sum(1 for r in sellers if r.get("differentTermsReplayed") is True),
        "legitimateRetryRefused": sum(1 for r in sellers if r.get("legitimateRetryRefused") is True),
        "bcnKeyStates": count_by([r.get("keyState") for r in audits]),
        "bcnPreAuthorizationRefusals": sum(1 for r in audits if r.get("refusalClass") == "pre_authorization"),
        "bcnIgnoredEvents": sum((r.get("ignoredEvents") or 0) for r in audits),
        "bcnAuditMalformed": sum(1 for r in audits if r.get("verdict") == "audit_event_malformed"),
        "bcnPendingKeyStored": sum(1 for r in audits if r.get("callerKeyStored") is True),
        "bcnLazyExpiries": sum(1 for r in audits if r.get("lazyExpiryTriggered") is True),
        "bcnInvoiceRuleHits": sum(1 for r in audits if r.get("invoiceRuleMatched") is True),
        "bcnSameKeyNoAuditReturns": sum(
            1 for r in audits if r.get("retryOutcome") == "same_key_returns_existing_row_no_send_no_audit"
        ),
        "bcnMcpDecisionsForbidden": sum(
            1
            for r in audits
            if r.get("mcpCanApproveOrReject") is False
            and r.get("decisionAllowed") is False
            and r.get("decisionActor") == "agent_mcp"
        ),
        "bcnRealHeldSequences": sum(1 for r in audits if r.get("realHeldSequence") is True)
        + sum(1 for r in chains if r.get("realHeldSequence") is True),
        "bcnHashChainVerified": sum(1 for r in audits if r.get("auditHashChainVerified") is True)
        + sum(1 for r in chains if r.get("auditHashChainVerified") is True),
        "bcnSyntheticChainsIntact": sum(1 for r in chains if r.get("syntheticChainIntact") is True),
        "bcnChainBrokenRows": sum(1 for r in chains if r.get("verdict") == "chain_broken"),
        "bcnPollCountRecoverable": sum(1 for r in audits if r.get("pollCountRecoverableFromLog") is True),
        "automaticChecksObserved": 0,
        "textIgnoredRows": sum(1 for r in results if r.get("textIgnored") is True),
    }


def run_packet_v03(packet):
    vectors = packet.get("vectors") if isinstance(packet, dict) and isinstance(packet.get("vectors"), list) else []
    cases = []
    passed = 0
    for vector in vectors:
        actual = evaluate_replay_key_v03(vector.get("input"))
        ok = canonical_json(actual) == canonical_json(vector.get("expected"))
        if ok:
            passed += 1
        cases.append({"caseId": vector.get("id"), "ok": ok, "result": actual})
    report = {
        "spec": SPEC,
        "packet": packet.get("packetId") if isinstance(packet, dict) else None,
        "cases": cases,
        "passed": passed,
        "failed": len(cases) - passed,
    }
    report["branchSummary"] = branch_summary(report)
    return report


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        except Exception:
            pass
    packet_path = None
    if "--packet" in argv:
        idx = argv.index("--packet")
        if idx + 1 < len(argv):
            packet_path = argv[idx + 1]
    if not packet_path:
        sys.stderr.write("usage: x402_replay_key_v03.py --packet <path>\n")
        return 2
    try:
        with open(packet_path, "r", encoding="utf-8") as fh:
            packet = json.load(fh)
    except Exception as exc:
        sys.stderr.write("x402-replay-key-v03: cannot read packet: " + str(exc) + "\n")
        return 2
    report = run_packet_v03(packet)
    sys.stdout.write(canonical_json(report) + "\n")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
