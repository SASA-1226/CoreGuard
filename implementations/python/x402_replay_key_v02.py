#!/usr/bin/env python3
"""
x402_replay_key_v02.py -- CG-X402-REPLAY-KEY/2, packet cut v0.2, Python leg.

Mirror of packages/x402/replay-key-v02.mjs. Deterministic, offline, stdlib only.
No SQLite database, wallet, HTTP server, replay cache, node or chain lookup,
payment or debit. VERIFIED != SAFE.

Usage:
    python3 implementations/python/x402_replay_key_v02.py --packet spec/x402-replay-key-v0.2.json
"""
import copy
import hashlib
import json
import re
import sys

SPEC = "CG-X402-REPLAY-KEY/2"
PACKET_ID = "x402-replay-key-v0.2"
IDENTITY_MODES = ["signed_bytes", "terms_route", "terms_route_payer", "terms_route_payer_body"]
VERIFICATIONS = ["verified", "unknown_transaction", "invalid"]
RETRY_KEYS = ["same", "fresh"]
AUDIT_PATH_EVENTS = ["refused", "pending", "sent", "failed", "reconciled"]
SELLER_SCOPE = {
    "identityKeyIncludesRoute": True,
    "signedBytesQuestion": "who_may_collect_it",
    "termsRouteQuestion": "same_purchase",
    "payerQuestion": "second_wallet_same_terms",
    "payerMustBeVerified": True,
    "payerHeaderIgnored": True,
    "termsRouteExactList": "scheme,network,asset.toLowerCase(),amount,payTo.toLowerCase(),method.toUpperCase(),path",
}
AUDIT_SCOPE = {
    "source": "documented_event_names_from_issue_4198_bytecoin_comment",
    "eventsOnPath": "refused,pending,sent,failed,reconciled",
    "refusedRowStoredWithoutCallerKey": True,
    "noopCheckWritesNoEvent": True,
    "pollCountRecoverableFromLog": False,
    "hashChainFieldsPresent": True,
    "hashChainVerified": False,
    "realHeldSequenceAvailable": False,
    "pendingKeyPolicy": "conservative_hold",
    "postAuthorizationRefusalInBcnPay": False,
    "payerInBcnRecords": False,
}
BOUNDARY = (
    "Offline grader over caller-supplied seller requests/prior rows and caller-supplied audit-log lines. "
    "No SQLite database, wallet, HTTP server, replay cache, node or chain lookup, payment or debit. "
    "The terms-and-route preimage is printed so it can be compared byte for byte. "
    "Payer must be the verified payer; an asserted header is ignored. "
    "The bcn-pay path uses documented event names only: no real held sequence was supplied, and the audit hash chain is not recomputed. "
    "VERIFIED != SAFE; PASS != SAFE."
)
TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
AMOUNT_RE = re.compile(r"^[0-9]+$")
EVM_PAYER_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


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


def is_amount_value(v):
    return (non_empty(v) and bool(AMOUNT_RE.fullmatch(v))) or is_nonneg_int(v)


def normalize_payer(payer):
    return payer.lower() if EVM_PAYER_RE.fullmatch(payer) else payer


def terms_route_fields(terms, method, path):
    return [
        terms["scheme"],
        terms["network"],
        terms["asset"].lower(),
        terms["amount"],
        terms["payTo"].lower(),
        method.upper(),
        path,
    ]


def compact_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def normalize_terms_route(terms, method, path):
    return compact_json(terms_route_fields(terms, method, path))


def normalize_terms_route_with_payer(terms, method, path, payer):
    fields = terms_route_fields(terms, method, path)
    fields.append(normalize_payer(payer))
    return compact_json(fields)


def fingerprint_inputs(request):
    terms_route_preimage = normalize_terms_route(request["terms"], request["method"], request["path"])
    terms_route_fingerprint = sha256_hex(terms_route_preimage)
    has_payer = non_empty(request.get("verifiedPayer"))
    terms_route_payer_preimage = (
        normalize_terms_route_with_payer(request["terms"], request["method"], request["path"], request["verifiedPayer"])
        if has_payer
        else None
    )
    terms_route_payer_fingerprint = sha256_hex(terms_route_payer_preimage) if has_payer else None
    body_sha256 = sha256_hex(request["body"])
    return {
        "termsRoutePreimage": terms_route_preimage,
        "termsRouteFingerprint": terms_route_fingerprint,
        "termsRoutePayerPreimage": terms_route_payer_preimage,
        "termsRoutePayerFingerprint": terms_route_payer_fingerprint,
        "payerNormalized": normalize_payer(request["verifiedPayer"]) if has_payer else None,
        "signedBytesFingerprint": sha256_hex(request["signatureBytes"]) + ":" + body_sha256,
        "bodySha256": body_sha256,
    }


def selected_fingerprint(mode, fp):
    if mode == "signed_bytes":
        return fp["signedBytesFingerprint"]
    if mode == "terms_route":
        return fp["termsRouteFingerprint"]
    if mode == "terms_route_payer":
        return fp["termsRoutePayerFingerprint"]
    return fp["termsRoutePayerFingerprint"] + ":" + fp["bodySha256"]


def base_result():
    return {
        "spec": SPEC,
        "side": None,
        "verdict": "input_invalid",
        "reason": "input_malformed",
        "issues": [],
        "boundary": BOUNDARY,
        "keyScope": {"namespace": "one_owner_one_agent_local_db", "requestKeySentToSeller": False},
        "sellerScope": dict(SELLER_SCOPE),
        "auditScope": dict(AUDIT_SCOPE),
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
    }


def validate_terms(terms, prefix, issues):
    if not is_object(terms):
        issues.append(prefix + "_TERMS_NOT_OBJECT")
        return
    for field in ["scheme", "network", "asset", "payTo"]:
        if not non_empty(terms.get(field)):
            issues.append(prefix + "_TERM_" + field.upper() + "_INVALID")
    if not is_amount_value(terms.get("amount")):
        issues.append(prefix + "_TERM_AMOUNT_INVALID")


def validate_payer_field(obj, prefix, issues):
    if "verifiedPayer" in obj and obj.get("verifiedPayer") is not None and not non_empty(obj.get("verifiedPayer")):
        issues.append(prefix + "_VERIFIED_PAYER_INVALID")
    if "assertedPayerHeader" in obj and obj.get("assertedPayerHeader") is not None and not non_empty(obj.get("assertedPayerHeader")):
        issues.append(prefix + "_ASSERTED_PAYER_HEADER_INVALID")


def evaluate_seller(inp, base):
    issues = []
    mode = inp.get("identityMode")
    if mode not in IDENTITY_MODES:
        issues.append("IDENTITY_MODE_INVALID")
    request = inp.get("request") if is_object(inp.get("request")) else None
    if request is None:
        issues.append("REQUEST_NOT_OBJECT")
    else:
        for field in ["id", "method", "path", "signatureBytes"]:
            if not non_empty(request.get(field)):
                issues.append("REQUEST_" + field.upper() + "_INVALID")
        if not isinstance(request.get("body"), str):
            issues.append("REQUEST_BODY_INVALID")
        validate_terms(request.get("terms"), "REQUEST", issues)
        validate_payer_field(request, "REQUEST", issues)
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
            validate_terms(prior.get("terms"), "PRIOR", issues)
            validate_payer_field(prior, "PRIOR", issues)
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
    payer_mode = mode in ("terms_route_payer", "terms_route_payer_body")
    if payer_mode and request is not None:
        if not non_empty(request.get("verifiedPayer")):
            issues.append("PAYER_NOT_VERIFIED")
            if non_empty(request.get("assertedPayerHeader")):
                issues.append("PAYER_HEADER_IGNORED")
    if payer_mode and prior is not None and is_object(prior) and not non_empty(prior.get("verifiedPayer")):
        issues.append("PRIOR_PAYER_NOT_VERIFIED")
    if issues:
        out = copy.deepcopy(base)
        out.update({
            "side": "seller",
            "verdict": "input_invalid",
            "reason": "input_malformed",
            "issues": issues,
            "identityMode": mode if mode in IDENTITY_MODES else None,
            "httpStatus": None,
            "payerSource": (
                "verified_payload"
                if request is not None and non_empty(request.get("verifiedPayer"))
                else "asserted_header_rejected"
                if request is not None and non_empty(request.get("assertedPayerHeader"))
                else None
            ),
        })
        return out

    req_fp = fingerprint_inputs(request)
    prior_fp = fingerprint_inputs(prior) if prior is not None else None
    ttl = policy["replayTtlSeconds"]
    prior_matches_id = prior is not None and prior.get("id") == request.get("id")
    expired = prior_matches_id and prior["ageSeconds"] >= ttl
    remaining = max(0, ttl - prior["ageSeconds"]) if prior_matches_id else None
    active_prior = prior_matches_id and not expired
    req_payer_source = "verified_payload" if non_empty(request.get("verifiedPayer")) else None
    out = copy.deepcopy(base)
    out.update({
        "side": "seller",
        "issues": [],
        "cacheMode": "identity_bound",
        "identityMode": mode,
        "replayWindowSeconds": ttl,
        "termsRoutePreimage": req_fp["termsRoutePreimage"],
        "termsRouteFingerprint": req_fp["termsRouteFingerprint"],
        "termsRoutePayerPreimage": req_fp["termsRoutePayerPreimage"],
        "termsRoutePayerFingerprint": req_fp["termsRoutePayerFingerprint"],
        "signedBytesFingerprint": req_fp["signedBytesFingerprint"],
        "bodySha256": req_fp["bodySha256"],
        "payerSource": req_payer_source,
        "payerNormalized": req_fp["payerNormalized"],
    })

    if active_prior:
        route_matches = prior.get("method") == request.get("method") and prior.get("path") == request.get("path")
        stored = {"status": prior["storedResponse"]["status"], "body": prior["storedResponse"]["body"]}
        if not route_matches:
            out.update({
                "verdict": "conflict_409_request_binding_mismatch",
                "reason": "same_id_different_method_or_path",
                "httpStatus": 409,
                "conflict": True,
                "replay": False,
                "storedResponseServed": None,
                "routeMatches": False,
                "requestBindingChecked": True,
                "identityChecked": False,
                "fingerprintChecked": False,
                "identityMatches": None,
                "remainingTtlSeconds": remaining,
                "verificationRequired": False,
                "unknownTxCheckPerformed": False,
                "rowWritten": False,
                "debitedUnits": 0,
            })
            return out
        req_selected = selected_fingerprint(mode, req_fp)
        prior_selected = selected_fingerprint(mode, prior_fp)
        identity_matches = req_selected == prior_selected
        same_terms_route = req_fp["termsRouteFingerprint"] == prior_fp["termsRouteFingerprint"]
        same_payer = (
            req_fp["payerNormalized"] == prior_fp["payerNormalized"]
            if req_fp["payerNormalized"] is not None and prior_fp["payerNormalized"] is not None
            else None
        )
        same_body = req_fp["bodySha256"] == prior_fp["bodySha256"]
        same_signature_bytes = req_fp["signedBytesFingerprint"] == prior_fp["signedBytesFingerprint"]
        re_sign_same_payer = same_terms_route and same_payer is True and same_body and not same_signature_bytes
        second_wallet_same_terms = same_terms_route and same_payer is False
        different_body_same_terms_payer = same_terms_route and same_payer is True and not same_body
        out.update({
            "routeMatches": True,
            "requestBindingChecked": True,
            "identityChecked": True,
            "fingerprintChecked": True,
            "identityMatches": identity_matches,
            "sameTermsRoute": same_terms_route,
            "samePayer": same_payer,
            "sameBody": same_body,
            "sameSignatureBytes": same_signature_bytes,
            "reSignSamePayer": re_sign_same_payer,
            "secondWalletSameTerms": second_wallet_same_terms,
            "differentBodySameTermsPayer": different_body_same_terms_payer,
            "remainingTtlSeconds": remaining,
            "replayExpired": False,
            "verificationRequired": False,
            "unknownTxCheckPerformed": False,
            "rowWritten": False,
            "debitedUnits": 0,
        })
        if identity_matches:
            out.update({
                "verdict": "replay_hit_identity_matched",
                "reason": "stored_response_replayed_under_selected_identity",
                "httpStatus": stored["status"],
                "conflict": False,
                "replay": True,
                "storedResponseServed": stored,
                "legitimateRetryRefused": False,
                "secondWalletServedFirstBody": second_wallet_same_terms,
                "storedBodyServedForDifferentBody": not same_body,
                "differentTermsReplayed": not same_terms_route,
            })
            return out
        out.update({
            "verdict": "conflict_409_identity_mismatch",
            "reason": "same_id_and_route_but_selected_identity_differs",
            "httpStatus": 409,
            "conflict": True,
            "replay": False,
            "storedResponseServed": None,
            "legitimateRetryRefused": re_sign_same_payer,
            "secondWalletServedFirstBody": False,
            "storedBodyServedForDifferentBody": False,
            "differentTermsReplayed": False,
        })
        return out

    out.update({
        "routeMatches": None,
        "requestBindingChecked": False,
        "identityChecked": False,
        "fingerprintChecked": False,
        "identityMatches": None,
        "replay": False,
        "conflict": False,
        "storedResponseServed": None,
        "replayExpired": expired,
        "remainingTtlSeconds": 0 if expired else None,
        "verificationRequired": True,
        "legitimateRetryRefused": False,
        "secondWalletServedFirstBody": False,
        "storedBodyServedForDifferentBody": False,
        "differentTermsReplayed": False,
    })
    if inp.get("verification") == "verified":
        out.update({
            "verdict": "replay_expired_then_verified_store_row_after_debit" if expired else "first_use_verified_store_row_after_debit",
            "reason": "ttl_elapsed_row_not_served_new_verification_and_debit" if expired else "row_written_only_after_verified_and_debited",
            "httpStatus": 200,
            "unknownTxCheckPerformed": False,
            "rowWritten": True,
            "debitedUnits": 1,
        })
        return out
    if inp.get("verification") == "unknown_transaction":
        if checks["used"] >= checks["limit"]:
            out.update({
                "verdict": "replay_expired_then_rate_limited_unknown_tx_check" if expired else "rate_limited_unknown_tx_check",
                "reason": "unknown_tx_check_rate_limited_no_row_no_node_call",
                "httpStatus": 429,
                "unknownTxCheckPerformed": False,
                "rowWritten": False,
                "debitedUnits": 0,
            })
            return out
        out.update({
            "verdict": "replay_expired_then_unknown_transaction_rejected" if expired else "unknown_transaction_rejected",
            "reason": "unknown_transaction_not_paid_no_row",
            "httpStatus": 402,
            "unknownTxCheckPerformed": True,
            "rowWritten": False,
            "debitedUnits": 0,
        })
        return out
    out.update({
        "verdict": "replay_expired_then_invalid_payment_rejected" if expired else "invalid_payment_rejected",
        "reason": "payment_not_verified_no_row",
        "httpStatus": 402,
        "unknownTxCheckPerformed": False,
        "rowWritten": False,
        "debitedUnits": 0,
    })
    return out


def audit_malformed(base, inp, issues, event_count):
    out = copy.deepcopy(base)
    out.update({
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
        "pollCountRecoverableFromLog": False,
        "textIgnored": True,
    })
    return out


def evaluate_bcn_audit(inp, base):
    issues = []
    if not non_empty(inp.get("requestKey")):
        issues.append("REQUEST_KEY_INVALID")
    if not isinstance(inp.get("events"), list):
        issues.append("EVENTS_NOT_ARRAY")
    retry_key = None
    if "retry" in inp and inp.get("retry") is not None:
        retry = inp.get("retry")
        if not is_object(retry) or retry.get("requestKey") not in RETRY_KEYS:
            issues.append("RETRY_KEY_INVALID")
        else:
            retry_key = retry["requestKey"]
    noop_checks = 0
    if "noopChecks" in inp and inp.get("noopChecks") is not None:
        if not is_nonneg_int(inp.get("noopChecks")):
            issues.append("NOOP_CHECKS_INVALID")
        else:
            noop_checks = inp["noopChecks"]
    if issues:
        out = copy.deepcopy(base)
        out.update({
            "side": "bcn_audit",
            "verdict": "input_invalid",
            "reason": "input_malformed",
            "issues": issues,
            "requestKey": inp.get("requestKey") if non_empty(inp.get("requestKey")) else None,
            "keyState": "none",
        })
        return out
    events = inp["events"]
    event_issues = []
    for i, ev in enumerate(events):
        if not is_object(ev):
            event_issues.append("AUDIT_" + str(i) + "_NOT_OBJECT")
            continue
        if not non_empty(ev.get("event")):
            event_issues.append("AUDIT_" + str(i) + "_EVENT_INVALID")
            continue
        if ev.get("event") not in AUDIT_PATH_EVENTS:
            continue
        tag = "AUDIT_" + str(i) + "_" + ev["event"].upper()

        def need_text(field):
            if not non_empty(ev.get(field)):
                event_issues.append(tag + "_" + field.upper() + "_INVALID")

        if not isinstance(ev.get("time"), str) or not TIME_RE.fullmatch(ev["time"]):
            event_issues.append("AUDIT_" + str(i) + "_TIME_INVALID")
        if not isinstance(ev.get("prev"), str):
            event_issues.append("AUDIT_" + str(i) + "_PREV_INVALID")
        if not non_empty(ev.get("h")):
            event_issues.append("AUDIT_" + str(i) + "_HASH_INVALID")
        need_text("id")
        if ev["event"] in ("refused", "pending"):
            need_text("address")
            need_text("why")
            need_text("reason")
            if not is_amount_value(ev.get("amount")):
                event_issues.append(tag + "_AMOUNT_INVALID")
        elif ev["event"] == "sent":
            need_text("address")
            need_text("tx")
            need_text("by")
            if not is_amount_value(ev.get("amount")):
                event_issues.append(tag + "_AMOUNT_INVALID")
            if not is_amount_value(ev.get("fee")):
                event_issues.append(tag + "_FEE_INVALID")
        elif ev["event"] == "failed":
            need_text("why")
            if "unknown" not in ev or not isinstance(ev.get("unknown"), bool):
                event_issues.append(tag + "_UNKNOWN_INVALID")
            if "tx" not in ev or not (ev.get("tx") is None or non_empty(ev.get("tx"))):
                event_issues.append(tag + "_TX_INVALID")
        elif ev["event"] == "reconciled":
            need_text("why")
            if ev.get("status") not in ("sent", "failed"):
                event_issues.append(tag + "_STATUS_INVALID")
            if "tx" not in ev or not (ev.get("tx") is None or non_empty(ev.get("tx"))):
                event_issues.append(tag + "_TX_INVALID")
    if event_issues:
        return audit_malformed(base, inp, event_issues, len(events))

    st = {
        "keyState": "free",
        "refusalClass": "none",
        "authorizationExists": None,
        "paymentsCreated": 0,
        "amountCounted": False,
        "reconcileRequired": False,
        "transactionHash": None,
        "reason": "key_free_no_payment",
        "ignoredEvents": 0,
        "pathEventCount": 0,
        "chainFieldsPresent": True,
    }
    for i, ev in enumerate(events):
        if ev.get("event") not in AUDIT_PATH_EVENTS:
            st["ignoredEvents"] += 1
            continue
        st["pathEventCount"] += 1
        if not isinstance(ev.get("prev"), str) or not non_empty(ev.get("h")):
            st["chainFieldsPresent"] = False
        kind = ev["event"]
        if kind == "refused":
            if st["keyState"] != "free":
                return audit_malformed(base, inp, ["AUDIT_" + str(i) + "_REFUSED_AFTER_KEY_HELD"], len(events))
            st["refusalClass"] = "pre_authorization"
            st["authorizationExists"] = False
            st["paymentsCreated"] = 0
            st["amountCounted"] = False
            st["reconcileRequired"] = False
            st["reason"] = "pre_authorization_refusal_row_stored_without_caller_key"
        elif kind == "pending":
            if st["keyState"] != "free":
                return audit_malformed(base, inp, ["AUDIT_" + str(i) + "_PENDING_ON_NON_FREE_KEY"], len(events))
            st["keyState"] = "pending_owner"
            st["authorizationExists"] = None
            st["paymentsCreated"] = 1
            st["amountCounted"] = False
            st["reconcileRequired"] = False
            st["reason"] = "pending_awaits_owner_conservative_key_hold"
        elif kind == "sent":
            if st["keyState"] not in ("free", "pending_owner"):
                return audit_malformed(base, inp, ["AUDIT_" + str(i) + "_SENT_WITHOUT_PENDING_OR_FREE_KEY"], len(events))
            st["keyState"] = "sent_unsettled"
            st["authorizationExists"] = True
            st["paymentsCreated"] = 1
            st["amountCounted"] = True
            st["reconcileRequired"] = True
            st["transactionHash"] = ev.get("tx")
            st["reason"] = "sent_broadcast_unsettled_counted"
        elif kind == "failed":
            if st["keyState"] not in ("free", "pending_owner", "sent_unsettled"):
                return audit_malformed(base, inp, ["AUDIT_" + str(i) + "_FAILED_ON_INVALID_KEY_STATE"], len(events))
            st["authorizationExists"] = True
            st["paymentsCreated"] = 1
            if ev.get("unknown") is True:
                st["keyState"] = "sending"
                st["amountCounted"] = True
                st["reconcileRequired"] = True
                st["transactionHash"] = ev.get("tx") if "tx" in ev else None
                st["reason"] = "failed_unknown_true_stays_sending_counted"
            else:
                st["keyState"] = "failed_bound"
                st["amountCounted"] = False
                st["reconcileRequired"] = False
                st["transactionHash"] = ev.get("tx") if "tx" in ev else None
                st["reason"] = "failed_unknown_false_key_stays_bound"
        elif kind == "reconciled":
            if st["keyState"] not in ("sending", "sent_unsettled"):
                return audit_malformed(base, inp, ["AUDIT_" + str(i) + "_RECONCILED_WITHOUT_SENDING_RECORD"], len(events))
            st["authorizationExists"] = True
            st["paymentsCreated"] = 1
            st["transactionHash"] = ev.get("tx") if "tx" in ev else None
            if ev.get("status") == "sent":
                st["keyState"] = "settled"
                st["amountCounted"] = True
                st["reconcileRequired"] = False
                st["reason"] = "reconciled_sent_settled"
            else:
                st["keyState"] = "released_failed"
                st["amountCounted"] = False
                st["reconcileRequired"] = False
                st["reason"] = "reconciled_failed_released_key_stays_bound"

    key_reusable = st["keyState"] == "free"
    fresh_may_start = st["keyState"] in ("free", "failed_bound", "released_failed", "settled")
    new_payment_rule = "blocked_while_unresolved"
    if key_reusable:
        new_payment_rule = "same_key_allowed"
    elif fresh_may_start:
        new_payment_rule = "fresh_key_required"
    retry_outcome = None
    if retry_key is not None:
        if st["keyState"] == "free":
            retry_outcome = "fresh_attempt_allowed"
        elif fresh_may_start:
            retry_outcome = "replay_existing_state" if retry_key == "same" else "fresh_key_can_start_new_payment"
        elif st["keyState"] in ("pending_owner", "sending", "sent_unsettled"):
            retry_outcome = "replay_existing_state" if retry_key == "same" else "blocked_unresolved_payment"
    out = copy.deepcopy(base)
    out.update({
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
        "newPaymentAllowed": retry_outcome in ("fresh_attempt_allowed", "fresh_key_can_start_new_payment"),
        "freshKeyMayStartNewPayment": fresh_may_start,
        "noopChecksProvided": noop_checks,
        "noopChecksVisibleInLog": 0,
        "pollCountRecoverableFromLog": False,
        "auditHashChainFieldsPresent": st["chainFieldsPresent"],
        "auditHashChainVerified": False,
        "realHeldSequence": False,
    })
    return out


def evaluate_replay_key_v02(inp=None):
    if inp is None:
        inp = {}
    base = base_result()
    if not is_object(inp):
        out = copy.deepcopy(base)
        out.update({"verdict": "input_invalid", "reason": "input_malformed", "issues": ["INPUT_NOT_OBJECT"], "keyState": "none"})
        return out
    if inp.get("side") == "seller":
        return evaluate_seller(inp, base)
    if inp.get("side") == "bcn_audit":
        return evaluate_bcn_audit(inp, base)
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
    sellers = [r for r in results if r.get("side") == "seller"]
    audits = [r for r in results if r.get("side") == "bcn_audit"]
    defect_rows = sum(
        1
        for r in sellers
        if r.get("secondWalletServedFirstBody") or r.get("storedBodyServedForDifferentBody") or r.get("differentTermsReplayed")
    )
    return {
        "rows": len(results),
        "sellerRows": len(sellers),
        "bcnRows": len(audits),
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
        "bcnRealHeldSequences": sum(1 for r in audits if r.get("realHeldSequence") is True),
        "bcnHashChainVerified": sum(1 for r in audits if r.get("auditHashChainVerified") is True),
        "bcnPollCountRecoverable": sum(1 for r in audits if r.get("pollCountRecoverableFromLog") is True),
        "automaticChecksObserved": 0,
        "textIgnoredRows": sum(1 for r in results if r.get("textIgnored") is True),
    }


def run_packet_v02(packet):
    vectors = packet.get("vectors") if isinstance(packet, dict) and isinstance(packet.get("vectors"), list) else []
    cases = []
    passed = 0
    for vector in vectors:
        actual = evaluate_replay_key_v02(vector.get("input"))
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
        sys.stderr.write("usage: x402_replay_key_v02.py --packet <path>\n")
        return 2
    try:
        with open(packet_path, "r", encoding="utf-8") as fh:
            packet = json.load(fh)
    except Exception as exc:
        sys.stderr.write("x402-replay-key-v02: cannot read packet: " + str(exc) + "\n")
        return 2
    report = run_packet_v02(packet)
    sys.stdout.write(canonical_json(report) + "\n")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
