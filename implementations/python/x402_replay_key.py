#!/usr/bin/env python3
"""
x402_replay_key.py -- CG-X402-REPLAY-KEY/1, packet cut v0.1, Python leg.

Mirror of packages/x402/replay-key.mjs. Deterministic, offline, stdlib only.
No SQLite database, wallet, HTTP server, replay cache, node or chain lookup,
payment or debit. VERIFIED != SAFE.

Usage:
    python3 implementations/python/x402_replay_key.py --packet spec/x402-replay-key-v0.1.json
"""
import copy
import hashlib
import json
import sys

SPEC = "CG-X402-REPLAY-KEY/1"
PACKET_ID = "x402-replay-key-v0.1"
CALLER_EVENT_KINDS = ["refusal", "bind", "wallet_error", "no_answer", "accepted", "settled", "reconcile"]
CACHE_MODES = ["request_bound", "payment_id_only"]
VERIFICATIONS = ["verified", "unknown_transaction", "invalid"]
RETRY_KEYS = ["same", "fresh"]
KEY_SCOPE = {
    "namespace": "one_owner_one_agent_local_db",
    "requestKeySentToSeller": False,
    "sharedNamespaceExhaustion": False,
}
SELLER_SCOPE = {
    "payerIdentity": "bound_to_proof",
    "replayPathRecoversSigner": False,
    "idNamespace": "paid_transaction_plus_caller_id",
    "rowWrittenAfterVerifiedAndDebited": True,
}
BOUNDARY = (
    "Caller-supplied lifecycle events and one supplied seller request/prior row. "
    "No SQLite transaction, wallet, HTTP server, replay cache, node or chain lookup, payment or debit. "
    "The caller key is local and never sent to the seller; the seller replay path binds to the proof, not to an inferred payer. "
    "VERIFIED != SAFE; PASS != SAFE."
)
UNRESOLVED_STATES = ["bound", "sending", "accepted", "post_authorization_refusal_pending"]
FRESH_KEY_STATES = ["free", "failed_bound", "released_failed", "settled"]


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_object(v):
    return isinstance(v, dict)


def non_empty(v):
    return isinstance(v, str) and len(v) > 0


def is_nonneg_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def fingerprint_of(request):
    return sha256_hex(request["signatureBytes"]) + ":" + sha256_hex(request["body"])


def base_result():
    return {
        "spec": SPEC,
        "side": None,
        "verdict": "input_invalid",
        "reason": "input_malformed",
        "issues": [],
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
        "retryOutcome": None,
        "newPaymentAllowed": False,
        "freshKeyMayStartNewPayment": False,
        "newPaymentRule": "none",
        "keyScope": dict(KEY_SCOPE),
        "cacheMode": None,
        "httpStatus": None,
        "conflict": False,
        "replay": False,
        "storedResponseServed": None,
        "responseMatchesRequest": None,
        "requestBindingChecked": False,
        "fingerprintChecked": False,
        "signerRecoveredOnReplay": None,
        "payerOnReplay": None,
        "replayWindowSeconds": None,
        "remainingTtlSeconds": None,
        "replayExpired": False,
        "verificationRequired": False,
        "unknownTxCheckPerformed": None,
        "rowWritten": False,
        "debitedUnits": 0,
        "sellerScope": dict(SELLER_SCOPE),
        "textIgnored": True,
        "boundary": BOUNDARY,
    }


def caller_invalid(base, issues, request_key):
    out = copy.deepcopy(base)
    out.update({
        "side": "caller",
        "verdict": "input_invalid",
        "reason": "input_malformed",
        "issues": issues,
        "requestKey": request_key if non_empty(request_key) else None,
        "keyState": "none",
    })
    return out


def caller_malformed(working, issues):
    out = copy.deepcopy(working)
    out.update({
        "verdict": "event_malformed",
        "reason": "event_malformed",
        "keyState": "none",
        "keyReusable": False,
        "retryOutcome": None,
        "newPaymentAllowed": False,
        "freshKeyMayStartNewPayment": False,
        "newPaymentRule": "none",
        "paymentsCreated": 0,
        "amountCountedInRollingLimit": False,
        "reconcileRequired": False,
        "transactionHash": None,
        "issues": issues,
    })
    return out


def evaluate_caller(inp, base):
    key_issues = []
    if not non_empty(inp.get("requestKey")):
        key_issues.append("REQUEST_KEY_INVALID")
    if not isinstance(inp.get("events"), list):
        key_issues.append("EVENTS_NOT_ARRAY")
    retry_key = None
    if "retry" in inp and inp.get("retry") is not None:
        retry = inp.get("retry")
        if not is_object(retry) or retry.get("requestKey") not in RETRY_KEYS:
            key_issues.append("RETRY_KEY_INVALID")
        else:
            retry_key = retry["requestKey"]
    if key_issues:
        return caller_invalid(base, key_issues, inp.get("requestKey"))

    events = inp["events"]
    event_issues = []
    for i, ev in enumerate(events):
        if not is_object(ev):
            event_issues.append("EVENT_" + str(i) + "_NOT_OBJECT")
            continue
        kind = ev.get("kind")
        if kind not in CALLER_EVENT_KINDS:
            event_issues.append("EVENT_" + str(i) + "_KIND_INVALID")
            continue
        if kind == "refusal":
            if "authorizationExists" not in ev:
                event_issues.append("EVENT_" + str(i) + "_AUTHORIZATION_EXISTS_MISSING")
            elif not isinstance(ev.get("authorizationExists"), bool):
                event_issues.append("EVENT_" + str(i) + "_AUTHORIZATION_EXISTS_INVALID")
            if "reason" in ev and ev.get("reason") is not None and not isinstance(ev.get("reason"), str):
                event_issues.append("EVENT_" + str(i) + "_REASON_INVALID")
        if kind == "wallet_error":
            if "errorCode" in ev and ev.get("errorCode") is not None and not isinstance(ev.get("errorCode"), str):
                event_issues.append("EVENT_" + str(i) + "_ERROR_CODE_INVALID")
            if "text" in ev and not isinstance(ev.get("text"), str):
                event_issues.append("EVENT_" + str(i) + "_TEXT_INVALID")
            if "transactionHash" in ev and ev.get("transactionHash") is not None and not non_empty(ev.get("transactionHash")):
                event_issues.append("EVENT_" + str(i) + "_TRANSACTION_HASH_INVALID")
        if kind == "no_answer":
            if "text" in ev and not isinstance(ev.get("text"), str):
                event_issues.append("EVENT_" + str(i) + "_TEXT_INVALID")
            if "transactionHash" in ev and ev.get("transactionHash") is not None and not non_empty(ev.get("transactionHash")):
                event_issues.append("EVENT_" + str(i) + "_TRANSACTION_HASH_INVALID")
        if kind in ("accepted", "settled"):
            if "receipt" in ev and ev.get("receipt") is not None and not isinstance(ev.get("receipt"), str):
                event_issues.append("EVENT_" + str(i) + "_RECEIPT_INVALID")
        if kind == "reconcile":
            if ev.get("outcome") not in ("found", "not_found_after_wait"):
                event_issues.append("EVENT_" + str(i) + "_RECONCILE_OUTCOME_INVALID")
    if event_issues:
        working = copy.deepcopy(base)
        working.update({"side": "caller", "requestKey": inp.get("requestKey"), "eventCount": len(events)})
        return caller_malformed(working, event_issues)

    working_base = copy.deepcopy(base)
    working_base.update({"side": "caller", "requestKey": inp.get("requestKey"), "eventCount": len(events)})
    st = {
        "keyState": "free",
        "refusalClass": "none",
        "authorizationExists": None,
        "paymentsCreated": 0,
        "amountCounted": False,
        "reconcileRequired": False,
        "transactionHash": None,
        "reason": "key_free_no_payment",
    }
    for i, ev in enumerate(events):
        kind = ev.get("kind")
        if kind == "refusal":
            if ev.get("authorizationExists") is False:
                if st["keyState"] != "free":
                    return caller_malformed(working_base, ["EVENT_" + str(i) + "_PRE_AUTHORIZATION_REFUSAL_AFTER_BIND"])
                st["refusalClass"] = "pre_authorization"
                st["authorizationExists"] = False
                st["reason"] = "pre_authorization_refusal_key_free"
            else:
                if st["keyState"] != "bound":
                    return caller_malformed(working_base, ["EVENT_" + str(i) + "_POST_AUTHORIZATION_REFUSAL_NEEDS_BOUND_KEY"])
                st["keyState"] = "post_authorization_refusal_pending"
                st["refusalClass"] = "post_authorization"
                st["authorizationExists"] = True
                st["amountCounted"] = True
                st["reconcileRequired"] = True
                st["reason"] = "post_authorization_refusal_keeps_key_bound"
        elif kind == "bind":
            if st["keyState"] != "free":
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_BIND_ON_NON_FREE_KEY"])
            st["keyState"] = "bound"
            st["paymentsCreated"] = 1
            st["reason"] = "key_bound_before_transaction_built"
        elif kind == "wallet_error":
            if st["keyState"] != "bound":
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_WALLET_EVENT_WITHOUT_BOUND_KEY"])
            if non_empty(ev.get("errorCode")):
                st["keyState"] = "failed_bound"
                st["amountCounted"] = False
                st["reconcileRequired"] = False
                st["reason"] = "wallet_error_failed_key_stays_bound"
            else:
                st["keyState"] = "sending"
                st["amountCounted"] = True
                st["reconcileRequired"] = True
                st["reason"] = "wallet_error_without_code_is_unknown"
                if non_empty(ev.get("transactionHash")):
                    st["transactionHash"] = ev["transactionHash"]
        elif kind == "no_answer":
            if st["keyState"] != "bound":
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_BROADCAST_WITHOUT_BOUND_KEY"])
            st["keyState"] = "sending"
            st["amountCounted"] = True
            st["reconcileRequired"] = True
            st["reason"] = "no_answer_stays_sending_counted"
            if non_empty(ev.get("transactionHash")):
                st["transactionHash"] = ev["transactionHash"]
        elif kind == "accepted":
            if st["keyState"] != "bound":
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_ACCEPTED_WITHOUT_BOUND_KEY"])
            st["keyState"] = "accepted"
            st["amountCounted"] = True
            st["reconcileRequired"] = False
            st["reason"] = "accepted_holds_key"
        elif kind == "settled":
            if st["keyState"] not in ("bound", "accepted"):
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_SETTLED_NEEDS_BOUND_OR_ACCEPTED_KEY"])
            st["keyState"] = "settled"
            st["amountCounted"] = True
            st["reconcileRequired"] = False
            st["reason"] = "settled_key_stays_bound_replay_returns_stored_state"
        elif kind == "reconcile":
            if st["keyState"] not in ("sending", "post_authorization_refusal_pending"):
                return caller_malformed(working_base, ["EVENT_" + str(i) + "_RECONCILE_WITHOUT_UNRESOLVED_RECORD"])
            if ev.get("outcome") == "found":
                st["keyState"] = "settled"
                st["amountCounted"] = True
                st["reconcileRequired"] = False
                st["reason"] = "reconcile_found_settled"
            else:
                st["keyState"] = "released_failed"
                st["amountCounted"] = False
                st["reconcileRequired"] = False
                st["reason"] = "reconcile_not_found_after_wait_failed_key_stays_bound"

    key_reusable = st["keyState"] == "free"
    fresh_may_start = st["keyState"] in FRESH_KEY_STATES
    new_payment_rule = "blocked_while_unresolved"
    if key_reusable:
        new_payment_rule = "same_key_allowed"
    elif fresh_may_start:
        new_payment_rule = "fresh_key_required"
    retry_outcome = None
    if retry_key is not None:
        if st["keyState"] == "free":
            retry_outcome = "fresh_attempt_allowed"
        elif st["keyState"] in FRESH_KEY_STATES:
            retry_outcome = "replay_existing_state" if retry_key == "same" else "fresh_key_can_start_new_payment"
        elif st["keyState"] in UNRESOLVED_STATES:
            retry_outcome = "replay_existing_state" if retry_key == "same" else "blocked_unresolved_payment"
    new_payment_allowed = retry_outcome in ("fresh_attempt_allowed", "fresh_key_can_start_new_payment")
    out = copy.deepcopy(base)
    out.update({
        "side": "caller",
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
        "eventCount": len(events),
        "retryOutcome": retry_outcome,
        "newPaymentAllowed": new_payment_allowed,
        "freshKeyMayStartNewPayment": fresh_may_start,
        "newPaymentRule": new_payment_rule,
    })
    return out


def evaluate_seller(inp, base):
    issues = []
    if inp.get("cacheMode") not in CACHE_MODES:
        issues.append("CACHE_MODE_INVALID")
    request = inp.get("request") if is_object(inp.get("request")) else None
    if request is None:
        issues.append("REQUEST_NOT_OBJECT")
    else:
        for field in ["id", "method", "path", "signatureBytes"]:
            if not non_empty(request.get(field)):
                issues.append("REQUEST_" + field.upper() + "_INVALID")
        if not isinstance(request.get("body"), str):
            issues.append("REQUEST_BODY_INVALID")
    if inp.get("verification") not in VERIFICATIONS:
        issues.append("VERIFICATION_INVALID")
    policy = inp.get("policy") if is_object(inp.get("policy")) else None
    checks = None
    if policy is None:
        issues.append("POLICY_NOT_OBJECT")
    else:
        if not is_nonneg_int(policy.get("replayTtlSeconds")):
            issues.append("POLICY_REPLAY_TTL_INVALID")
        if not is_object(policy.get("unknownTxChecks")):
            issues.append("POLICY_UNKNOWN_TX_CHECKS_INVALID")
        else:
            checks = policy["unknownTxChecks"]
            if not is_nonneg_int(checks.get("used")):
                issues.append("POLICY_UNKNOWN_TX_CHECKS_INVALID")
            if not is_nonneg_int(checks.get("limit")) or checks.get("limit") < 1:
                issues.append("POLICY_UNKNOWN_TX_CHECKS_INVALID")
    prior = inp.get("prior") if inp.get("prior") is not None else None
    if prior is not None:
        if not is_object(prior):
            issues.append("PRIOR_NOT_OBJECT")
        else:
            for field in ["id", "method", "path", "signatureBytes"]:
                if not non_empty(prior.get(field)):
                    issues.append("PRIOR_" + field.upper() + "_INVALID")
            if not isinstance(prior.get("body"), str):
                issues.append("PRIOR_BODY_INVALID")
            sr = prior.get("storedResponse")
            if (
                not is_object(sr)
                or not isinstance(sr.get("status"), int)
                or isinstance(sr.get("status"), bool)
                or sr.get("status") < 100
                or sr.get("status") > 599
                or not isinstance(sr.get("body"), str)
            ):
                issues.append("PRIOR_STORED_RESPONSE_INVALID")
            if not is_nonneg_int(prior.get("debitedUnits")) or prior.get("debitedUnits") < 1:
                issues.append("PRIOR_DEBITED_UNITS_INVALID")
            if not is_nonneg_int(prior.get("ageSeconds")):
                issues.append("PRIOR_AGE_SECONDS_INVALID")
    if issues:
        out = copy.deepcopy(base)
        out.update({
            "side": "seller",
            "verdict": "input_invalid",
            "reason": "input_malformed",
            "issues": issues,
            "cacheMode": inp.get("cacheMode") if inp.get("cacheMode") in CACHE_MODES else None,
            "signerRecoveredOnReplay": None,
            "payerOnReplay": None,
        })
        return out

    ttl = policy["replayTtlSeconds"]
    prior_matches_id = prior is not None and prior.get("id") == request.get("id")
    expired = prior_matches_id and prior["ageSeconds"] >= ttl
    remaining = max(0, ttl - prior["ageSeconds"]) if prior_matches_id else None
    active_prior = prior_matches_id and not expired
    base_seller = copy.deepcopy(base)
    base_seller.update({
        "side": "seller",
        "issues": [],
        "cacheMode": inp["cacheMode"],
        "replayWindowSeconds": ttl,
        "textIgnored": True,
    })

    if active_prior:
        stored = {"status": prior["storedResponse"]["status"], "body": prior["storedResponse"]["body"]}
        same_request = (
            prior["method"] == request["method"]
            and prior["path"] == request["path"]
            and prior["body"] == request["body"]
            and prior["signatureBytes"] == request["signatureBytes"]
        )
        if inp["cacheMode"] == "payment_id_only":
            verdict = "id_only_cache_hit_unbound" if same_request else "id_only_cache_serves_cached_body_for_different_request"
            out = copy.deepcopy(base_seller)
            out.update({
                "verdict": verdict,
                "reason": "payment_id_only_cache_does_not_bind_request" if same_request else "quickstart_payment_id_only_cache_serves_cached_body_to_different_request",
                "httpStatus": stored["status"],
                "conflict": False,
                "replay": True,
                "storedResponseServed": stored,
                "responseMatchesRequest": same_request,
                "requestBindingChecked": False,
                "fingerprintChecked": False,
                "signerRecoveredOnReplay": False,
                "payerOnReplay": "bound_to_proof",
                "remainingTtlSeconds": remaining,
                "replayExpired": False,
                "verificationRequired": False,
                "unknownTxCheckPerformed": False,
                "rowWritten": False,
                "debitedUnits": 0,
            })
            return out
        key_matches = prior["method"] == request["method"] and prior["path"] == request["path"]
        fp_matches = fingerprint_of(prior) == fingerprint_of(request)
        if key_matches and fp_matches:
            out = copy.deepcopy(base_seller)
            out.update({
                "verdict": "replay_hit_request_and_fingerprint_matched",
                "reason": "stored_response_replayed_without_reverification_or_signer_recovery",
                "httpStatus": stored["status"],
                "conflict": False,
                "replay": True,
                "storedResponseServed": stored,
                "responseMatchesRequest": same_request,
                "requestBindingChecked": True,
                "fingerprintChecked": True,
                "signerRecoveredOnReplay": False,
                "payerOnReplay": "bound_to_proof",
                "remainingTtlSeconds": remaining,
                "replayExpired": False,
                "verificationRequired": False,
                "unknownTxCheckPerformed": False,
                "rowWritten": False,
                "debitedUnits": 0,
            })
            return out
        verdict = "conflict_409_fingerprint_mismatch" if key_matches else "conflict_409_request_binding_mismatch"
        reason = "same_id_and_request_binding_but_fingerprint_differs" if key_matches else "same_id_different_method_or_path"
        out = copy.deepcopy(base_seller)
        out.update({
            "verdict": verdict,
            "reason": reason,
            "httpStatus": 409,
            "conflict": True,
            "replay": False,
            "storedResponseServed": None,
            "responseMatchesRequest": False,
            "requestBindingChecked": True,
            "fingerprintChecked": key_matches,
            "signerRecoveredOnReplay": False,
            "payerOnReplay": None,
            "remainingTtlSeconds": remaining,
            "replayExpired": False,
            "verificationRequired": False,
            "unknownTxCheckPerformed": False,
            "rowWritten": False,
            "debitedUnits": 0,
        })
        return out

    expired_row = expired
    tail = copy.deepcopy(base_seller)
    tail.update({
        "replayExpired": expired_row,
        "remainingTtlSeconds": 0 if expired_row else None,
        "verificationRequired": True,
        "replay": False,
        "conflict": False,
        "storedResponseServed": None,
        "responseMatchesRequest": None,
        "requestBindingChecked": False,
        "fingerprintChecked": False,
        "signerRecoveredOnReplay": False,
        "payerOnReplay": None,
    })
    if inp["verification"] == "verified":
        out = copy.deepcopy(tail)
        out.update({
            "verdict": "replay_expired_then_verified_store_row_after_debit" if expired_row else "first_use_verified_store_row_after_debit",
            "reason": "ttl_elapsed_row_not_served_new_verification_and_debit" if expired_row else "row_written_only_after_verified_and_debited",
            "httpStatus": 200,
            "unknownTxCheckPerformed": False,
            "rowWritten": True,
            "debitedUnits": 1,
        })
        return out
    if inp["verification"] == "unknown_transaction":
        if checks["used"] >= checks["limit"]:
            out = copy.deepcopy(tail)
            out.update({
                "verdict": "replay_expired_then_rate_limited_unknown_tx_check" if expired_row else "rate_limited_unknown_tx_check",
                "reason": "unknown_tx_check_rate_limited_no_row_no_node_call",
                "httpStatus": 429,
                "unknownTxCheckPerformed": False,
                "rowWritten": False,
                "debitedUnits": 0,
            })
            return out
        out = copy.deepcopy(tail)
        out.update({
            "verdict": "replay_expired_then_unknown_transaction_rejected" if expired_row else "unknown_transaction_rejected",
            "reason": "unknown_transaction_not_paid_no_row",
            "httpStatus": 402,
            "unknownTxCheckPerformed": True,
            "rowWritten": False,
            "debitedUnits": 0,
        })
        return out
    out = copy.deepcopy(tail)
    out.update({
        "verdict": "replay_expired_then_invalid_payment_rejected" if expired_row else "invalid_payment_rejected",
        "reason": "payment_not_verified_no_row",
        "httpStatus": 402,
        "unknownTxCheckPerformed": False,
        "rowWritten": False,
        "debitedUnits": 0,
    })
    return out


def evaluate_replay_key(inp=None):
    if inp is None:
        inp = {}
    base = base_result()
    if not is_object(inp):
        out = copy.deepcopy(base)
        out.update({"verdict": "input_invalid", "reason": "input_malformed", "issues": ["INPUT_NOT_OBJECT"], "keyState": "none"})
        return out
    if inp.get("side") == "caller":
        return evaluate_caller(inp, base)
    if inp.get("side") == "seller":
        return evaluate_seller(inp, base)
    out = copy.deepcopy(base)
    out.update({"verdict": "input_invalid", "reason": "side_invalid", "issues": ["SIDE_INVALID"], "keyState": "none"})
    return out


def count_by(values):
    out = {}
    for v in values:
        if isinstance(v, str):
            out[v] = out.get(v, 0) + 1
    return out


def branch_summary(report):
    results = [c.get("result", {}) for c in report.get("cases", [])]
    callers = [r for r in results if r.get("side") == "caller"]
    sellers = [r for r in results if r.get("side") == "seller"]
    return {
        "rows": len(results),
        "callerRows": len(callers),
        "sellerRows": len(sellers),
        "rowsByVerdict": count_by([r.get("verdict") for r in results]),
        "callerRowsByKeyState": count_by([r.get("keyState") for r in callers]),
        "callerPreAuthorizationRefusals": sum(1 for r in callers if r.get("refusalClass") == "pre_authorization"),
        "callerPostAuthorizationRefusals": sum(1 for r in callers if r.get("refusalClass") == "post_authorization"),
        "callerReplayStates": sum(1 for r in callers if r.get("retryOutcome") == "replay_existing_state"),
        "callerFreshAttemptsAllowed": sum(1 for r in callers if r.get("retryOutcome") in ("fresh_attempt_allowed", "fresh_key_can_start_new_payment")),
        "callerBlockedUnresolved": sum(1 for r in callers if r.get("retryOutcome") == "blocked_unresolved_payment"),
        "sellerConflicts409": sum(1 for r in sellers if r.get("httpStatus") == 409),
        "sellerReplayHits": sum(1 for r in sellers if r.get("replay") is True),
        "sellerDefectRows": sum(1 for r in sellers if r.get("verdict") == "id_only_cache_serves_cached_body_for_different_request"),
        "sellerRowsWritten": sum(1 for r in sellers if r.get("rowWritten") is True),
        "sellerRateLimited": sum(1 for r in sellers if r.get("httpStatus") == 429),
        "sellerStoredBodiesServed": sum(1 for r in sellers if r.get("storedResponseServed") is not None),
        "automaticChecksObserved": 0,
        "requestKeySentToSeller": False,
        "replayPathRecoversSigner": False,
        "textIgnoredRows": sum(1 for r in results if r.get("textIgnored") is True),
    }


def run_packet(packet):
    vectors = packet.get("vectors") if isinstance(packet, dict) and isinstance(packet.get("vectors"), list) else []
    cases = []
    passed = 0
    for vector in vectors:
        actual = evaluate_replay_key(vector.get("input"))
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
        sys.stderr.write("usage: x402_replay_key.py --packet <path>\n")
        return 2
    try:
        with open(packet_path, "r", encoding="utf-8") as fh:
            packet = json.load(fh)
    except Exception as exc:
        sys.stderr.write("x402-replay-key: cannot read packet: " + str(exc) + "\n")
        return 2
    report = run_packet(packet)
    sys.stdout.write(canonical_json(report) + "\n")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
