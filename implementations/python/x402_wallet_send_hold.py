#!/usr/bin/env python3
"""
x402_wallet_send_hold.py -- CG-X402-WALLET-SEND/1, packet cut v0.1, Python leg.

Mirror of packages/x402/wallet-send-hold.mjs. Deterministic, offline, stdlib
only. No wallet, node, chain lookup, automatic check or payment.
VERIFIED != SAFE.

Usage:
    python3 implementations/python/x402_wallet_send_hold.py --packet spec/x402-wallet-send-hold-v0.1.json
"""
import copy
import datetime
import json
import re
import sys

SPEC = "CG-X402-WALLET-SEND/1"
PACKET_ID = "x402-wallet-send-hold-v0.1"
CHECK_TRIGGERS = ["status_ask", "refetch"]
TRUST_SCOPE = {
    "releaseAuthority": "buyer_wallet",
    "chainCheck": False,
    "secondNodeCheck": False,
    "restoredWalletCouldFalselyDenySentTransaction": True,
}
BOUNDARY = (
    "Caller-supplied wallet events only. No wallet, node, chain lookup, automatic check or payment. "
    "Release trusts the buyer's own wallet; a restored old wallet could deny a transaction that did go out. "
    "A held row keeps the amount counted in the rolling limit. VERIFIED != SAFE; PASS != SAFE."
)
EVENT_KINDS = ["error_code", "no_answer", "sent", "unclear", "error_text_only", "not_found"]
PROPOSAL_KINDS = [
    "same_offer_same_key",
    "same_invoice_other_key_x402",
    "same_invoice_explicit_owner_repay",
    "new_offer_same_resource_x402",
    "new_offer_different_resource",
]
ISO_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")
HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DIGITS_RE = re.compile(r"^\d+$")
RELEASED_STATES = ["released_on_error_code", "released_after_negative_answer_and_wait"]
HOLD_STATES = ["held_sending", "release_pending_next_check"]
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def is_object(v):
    return isinstance(v, dict)


def non_empty(v):
    return isinstance(v, str) and len(v) > 0


def parse_iso_seconds(text):
    if not isinstance(text, str):
        return None
    m = ISO_RE.match(text)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups())
    if year < 1970:
        return None
    try:
        dt = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return int((dt - EPOCH).total_seconds())


def format_iso_seconds(seconds):
    dt = EPOCH + datetime.timedelta(seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def base_result():
    return {
        "spec": SPEC,
        "verdict": "input_invalid",
        "reservationStatus": "none",
        "newPaymentAllowed": False,
        "holdCause": "input_malformed",
        "reason": "attempt_malformed",
        "issues": [],
        "purchaseId": None,
        "transactionHash": None,
        "attemptAt": None,
        "earliestReleaseCheckAt": None,
        "minReleaseWaitSeconds": None,
        "waitElapsedSeconds": None,
        "decidingEvent": None,
        "eventCount": 0,
        "textIgnored": True,
        "amountCountedInRollingLimit": False,
        "check": {
            "triggers": list(CHECK_TRIGGERS),
            "automatic": False,
            "decidingTrigger": None,
            "decidingCheckAt": None,
        },
        "trustScope": dict(TRUST_SCOPE),
        "proposedPayment": None,
        "boundary": BOUNDARY,
    }


def event_out(ev):
    if not ev:
        return None
    return {
        "kind": ev["kind"],
        "at": ev["at"],
        "trigger": ev.get("trigger"),
        "errorCode": ev.get("errorCode"),
        "transactionHash": ev.get("transactionHash"),
    }


def decide_proposal(state, kind):
    if state in RELEASED_STATES:
        return {
            "kind": kind,
            "allowed": True,
            "reason": "reservation_released_new_payment_allowed",
            "explicitOwnerRepay": kind == "same_invoice_explicit_owner_repay",
        }
    if state not in HOLD_STATES:
        return {"kind": kind, "allowed": False, "reason": "record_not_valid", "explicitOwnerRepay": False}
    rules = {
        "same_offer_same_key": [False, "same_key_returns_same_row"],
        "same_invoice_other_key_x402": [False, "x402_fetch_never_repays_same_invoice"],
        "same_invoice_explicit_owner_repay": [True, "explicit_owner_repay_same_invoice_allowed"],
        "new_offer_same_resource_x402": [False, "x402_resource_hold_while_unconfirmed"],
        "new_offer_different_resource": [True, "outside_hold_scope_different_resource"],
    }
    allowed, reason = rules[kind]
    return {
        "kind": kind,
        "allowed": allowed,
        "reason": reason,
        "explicitOwnerRepay": kind == "same_invoice_explicit_owner_repay",
    }


def evaluate_wallet_send(inp=None):
    if inp is None:
        inp = {}
    base = base_result()
    if not is_object(inp):
        out = copy.deepcopy(base)
        out["issues"] = ["INPUT_NOT_OBJECT"]
        return out

    attempt = inp.get("attempt") if is_object(inp.get("attempt")) else None
    attempt_issues = []
    if attempt is None:
        attempt_issues.append("ATTEMPT_NOT_OBJECT")
    else:
        for field in ["purchaseId", "offerId", "invoiceId", "resource", "destination"]:
            if not non_empty(attempt.get(field)):
                attempt_issues.append("ATTEMPT_" + field.upper() + "_INVALID")
        if not isinstance(attempt.get("paymentId"), str) or not HASH_RE.match(attempt.get("paymentId")):
            attempt_issues.append("ATTEMPT_PAYMENT_ID_INVALID")
        amount = attempt.get("amount")
        if not isinstance(amount, str) or not DIGITS_RE.match(amount) or int(amount) <= 0:
            attempt_issues.append("ATTEMPT_AMOUNT_INVALID")
        if not isinstance(attempt.get("transactionHash"), str) or not HASH_RE.match(attempt.get("transactionHash")):
            attempt_issues.append("ATTEMPT_TRANSACTION_HASH_INVALID")
        if parse_iso_seconds(attempt.get("attemptAt")) is None:
            attempt_issues.append("ATTEMPT_ATTEMPT_AT_INVALID")
    if attempt_issues:
        out = copy.deepcopy(base)
        out["issues"] = attempt_issues
        out["purchaseId"] = attempt.get("purchaseId") if attempt and non_empty(attempt.get("purchaseId")) else None
        return out

    attempt_seconds = parse_iso_seconds(attempt["attemptAt"])
    raw_events = inp.get("walletEvents")
    working = copy.deepcopy(base)
    working["purchaseId"] = attempt["purchaseId"]
    working["transactionHash"] = attempt["transactionHash"]
    working["attemptAt"] = attempt["attemptAt"]
    working["eventCount"] = len(raw_events) if isinstance(raw_events, list) else 0

    policy = inp.get("policy")
    policy_issues = []
    if not is_object(policy):
        policy_issues.append("POLICY_NOT_OBJECT")
    else:
        mrw = policy.get("minReleaseWaitSeconds")
        if isinstance(mrw, bool) or not isinstance(mrw, int) or mrw < 0:
            policy_issues.append("POLICY_MIN_RELEASE_WAIT_INVALID")
    if policy_issues:
        out = copy.deepcopy(working)
        out.update({
            "verdict": "policy_malformed",
            "holdCause": "policy_malformed",
            "reason": "policy_malformed",
            "issues": policy_issues,
        })
        return out
    min_wait = policy["minReleaseWaitSeconds"]
    working["minReleaseWaitSeconds"] = min_wait
    working["earliestReleaseCheckAt"] = format_iso_seconds(attempt_seconds + min_wait)

    if not isinstance(raw_events, list):
        out = copy.deepcopy(working)
        out.update({
            "verdict": "event_malformed",
            "holdCause": "event_malformed",
            "reason": "event_malformed",
            "issues": ["WALLET_EVENTS_NOT_ARRAY"],
        })
        return out

    event_issues = []
    normalized = []
    for i, ev in enumerate(raw_events):
        if not is_object(ev):
            event_issues.append("EVENT_" + str(i) + "_NOT_OBJECT")
            continue
        at_seconds = parse_iso_seconds(ev.get("at"))
        if at_seconds is None:
            event_issues.append("EVENT_" + str(i) + "_AT_INVALID")
        elif at_seconds < attempt_seconds:
            event_issues.append("EVENT_" + str(i) + "_BEFORE_ATTEMPT")
        kind = ev.get("kind")
        if kind not in EVENT_KINDS:
            event_issues.append("EVENT_" + str(i) + "_KIND_INVALID")
        if "text" in ev and not isinstance(ev.get("text"), str):
            event_issues.append("EVENT_" + str(i) + "_TEXT_INVALID")
        if kind == "error_code" and not non_empty(ev.get("errorCode")):
            event_issues.append("EVENT_" + str(i) + "_ERROR_CODE_MISSING")
        trigger = None
        trigger_status = "none"
        if kind == "not_found":
            th = ev.get("transactionHash")
            if not isinstance(th, str) or not HASH_RE.match(th):
                event_issues.append("EVENT_" + str(i) + "_TRANSACTION_HASH_INVALID")
            raw_trigger = ev.get("trigger")
            if raw_trigger is None or raw_trigger == "":
                trigger_status = "missing"
            elif not isinstance(raw_trigger, str):
                trigger_status = "unrecognized"
            else:
                trigger = raw_trigger
                trigger_status = "allowed" if raw_trigger in CHECK_TRIGGERS else "unrecognized"
        normalized.append({
            "index": i,
            "kind": kind,
            "at": ev.get("at"),
            "atSeconds": at_seconds,
            "errorCode": ev.get("errorCode") if kind == "error_code" else None,
            "trigger": trigger,
            "triggerStatus": trigger_status,
            "transactionHash": ev.get("transactionHash") if kind == "not_found" else None,
        })
    if event_issues:
        out = copy.deepcopy(working)
        out.update({
            "verdict": "event_malformed",
            "holdCause": "event_malformed",
            "reason": "event_malformed",
            "issues": event_issues,
        })
        return out

    proposal_kind = None
    if "proposedPayment" in inp and inp.get("proposedPayment") is not None:
        pp = inp.get("proposedPayment")
        if not is_object(pp) or pp.get("kind") not in PROPOSAL_KINDS:
            out = copy.deepcopy(working)
            out.update({
                "verdict": "input_invalid",
                "holdCause": "proposed_payment_malformed",
                "reason": "proposed_payment_malformed",
                "issues": ["PROPOSED_PAYMENT_INVALID"],
            })
            return out
        proposal_kind = pp["kind"]

    pre_recorded_at = attempt.get("preRecordedAt")
    if pre_recorded_at is None or pre_recorded_at == "":
        out = copy.deepcopy(working)
        out.update({
            "verdict": "pre_record_violation",
            "reservationStatus": "held",
            "holdCause": "pre_record_missing",
            "reason": "pre_record_missing",
            "issues": ["PRE_RECORD_MISSING"],
            "amountCountedInRollingLimit": True,
        })
        if proposal_kind:
            out["proposedPayment"] = decide_proposal("pre_record_violation", proposal_kind)
        return out
    pre_seconds = parse_iso_seconds(pre_recorded_at)
    if pre_seconds is None:
        out = copy.deepcopy(working)
        out.update({
            "verdict": "pre_record_violation",
            "reservationStatus": "held",
            "holdCause": "pre_record_malformed",
            "reason": "pre_record_malformed",
            "issues": ["PRE_RECORD_AT_INVALID"],
            "amountCountedInRollingLimit": True,
        })
        if proposal_kind:
            out["proposedPayment"] = decide_proposal("pre_record_violation", proposal_kind)
        return out
    if pre_seconds > attempt_seconds:
        out = copy.deepcopy(working)
        out.update({
            "verdict": "pre_record_violation",
            "reservationStatus": "held",
            "holdCause": "pre_record_after_wallet_ask",
            "reason": "pre_record_after_wallet_ask",
            "issues": ["PRE_RECORD_AFTER_WALLET_ASK"],
            "amountCountedInRollingLimit": True,
        })
        if proposal_kind:
            out["proposedPayment"] = decide_proposal("pre_record_violation", proposal_kind)
        return out

    normalized.sort(key=lambda e: (e["atSeconds"], e["index"]))
    state = "held_sending"
    hold_cause = "awaiting_wallet_answer"
    reason = "no_wallet_answer_recorded"
    deciding = None
    wait_elapsed_seconds = None

    for ev in normalized:
        kind = ev["kind"]
        if kind == "error_code":
            state = "released_on_error_code"
            hold_cause = None
            reason = "wallet_error_code_answered"
            deciding = ev
            wait_elapsed_seconds = None
            break
        if kind == "no_answer":
            state = "held_sending"
            hold_cause = "wallet_no_answer_unknown"
            reason = "wallet_no_answer_holds"
            deciding = ev
            wait_elapsed_seconds = None
            continue
        if kind == "sent":
            state = "held_sending"
            hold_cause = "wallet_says_sent"
            reason = "wallet_says_sent_holds"
            deciding = ev
            wait_elapsed_seconds = None
            continue
        if kind == "unclear":
            state = "held_sending"
            hold_cause = "wallet_answer_unclear"
            reason = "wallet_answer_unclear_holds"
            deciding = ev
            wait_elapsed_seconds = None
            continue
        if kind == "error_text_only":
            state = "held_sending"
            hold_cause = "error_text_without_code_not_failure"
            reason = "error_text_cannot_fail_row"
            deciding = ev
            wait_elapsed_seconds = None
            continue
        # not_found
        deciding = ev
        if ev["triggerStatus"] == "missing":
            state = "held_sending"
            hold_cause = "check_trigger_missing"
            reason = "negative_answer_without_check_trigger"
            wait_elapsed_seconds = None
            continue
        if ev["triggerStatus"] == "unrecognized":
            state = "held_sending"
            hold_cause = "check_trigger_unrecognized"
            reason = "negative_answer_with_unrecognized_trigger"
            wait_elapsed_seconds = None
            continue
        if ev["transactionHash"].lower() != attempt["transactionHash"].lower():
            state = "held_sending"
            hold_cause = "release_wrong_transaction"
            reason = "negative_answer_for_other_transaction"
            wait_elapsed_seconds = None
            continue
        elapsed = ev["atSeconds"] - attempt_seconds
        if elapsed >= min_wait:
            state = "released_after_negative_answer_and_wait"
            hold_cause = None
            reason = "negative_answer_after_wait"
            wait_elapsed_seconds = elapsed
            break
        state = "release_pending_next_check"
        hold_cause = "release_wait_not_elapsed"
        reason = "negative_answer_before_wait_elapsed"
        wait_elapsed_seconds = elapsed

    released = state in RELEASED_STATES
    deciding_out = event_out(deciding)
    check = {
        "triggers": list(CHECK_TRIGGERS),
        "automatic": False,
        "decidingTrigger": (deciding.get("trigger") if deciding and deciding["kind"] == "not_found" else None),
        "decidingCheckAt": (deciding["at"] if deciding and deciding["kind"] == "not_found" else None),
    }
    out = copy.deepcopy(working)
    out.update({
        "verdict": state,
        "reservationStatus": "released" if released else "held",
        "newPaymentAllowed": released,
        "holdCause": hold_cause,
        "reason": reason,
        "issues": [],
        "waitElapsedSeconds": wait_elapsed_seconds,
        "decidingEvent": deciding_out,
        "amountCountedInRollingLimit": not released,
        "check": check,
    })
    if proposal_kind:
        out["proposedPayment"] = decide_proposal(state, proposal_kind)
    return out


def count_by(values):
    out = {}
    for v in values:
        if isinstance(v, str):
            out[v] = out.get(v, 0) + 1
    return out


def branch_summary(report):
    results = [c.get("result", {}) for c in report.get("cases", [])]
    released = sum(1 for r in results if r.get("reservationStatus") == "released")
    held = sum(1 for r in results if r.get("reservationStatus") == "held")
    invalid = sum(1 for r in results if r.get("reservationStatus") == "none")
    deciding = [r for r in results if r.get("decidingEvent") and r["decidingEvent"].get("kind") == "not_found"]
    return {
        "rows": len(results),
        "released": released,
        "held": held,
        "invalid": invalid,
        "rowsByVerdict": count_by([r.get("verdict") for r in results]),
        "rowsByHoldCause": count_by([r.get("holdCause") for r in results]),
        "negativeAnswerChecks": len(deciding),
        "checksWithPrintedTrigger": sum(1 for r in deciding if r.get("check", {}).get("decidingTrigger") is not None),
        "automaticChecksObserved": 0,
        "releaseAuthority": "buyer_wallet",
        "textIgnoredRows": sum(1 for r in results if r.get("textIgnored") is True),
    }


def run_packet(packet):
    vectors = packet.get("vectors") if isinstance(packet, dict) and isinstance(packet.get("vectors"), list) else []
    cases = []
    passed = 0
    for vector in vectors:
        actual = evaluate_wallet_send(vector.get("input"))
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
        sys.stderr.write("usage: x402_wallet_send_hold.py --packet <path>\n")
        return 2
    try:
        with open(packet_path, "r", encoding="utf-8") as fh:
            packet = json.load(fh)
    except Exception as exc:
        sys.stderr.write("x402-wallet-send-hold: cannot read packet: " + str(exc) + "\n")
        return 2
    report = run_packet(packet)
    sys.stdout.write(canonical_json(report) + "\n")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
