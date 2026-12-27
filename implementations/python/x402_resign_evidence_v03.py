#!/usr/bin/env python3
"""
x402_resign_evidence_v03.py — CG-X402-RESIGN-EVIDENCE/1, packet cut v0.3,
Python leg.

Mirror of packages/x402/resign-evidence-v03.mjs. Deterministic, offline,
caller-supplied money-side evidence only. No network, no signer, no facilitator,
no mirror-node call, no settlement, no finality claim. A result message is
never evidence. VERIFIED != SAFE; PASS != SAFE.

Usage:
    python3 implementations/python/x402_resign_evidence_v03.py --packet spec/x402-resign-evidence-v0.3.json
"""

import calendar
import copy
import datetime
import json
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", newline="\n")
except Exception:
    pass

SPEC = "CG-X402-RESIGN-EVIDENCE/1"
BOUNDARY = (
    "Caller-supplied money-side evidence only. No network, no signer, no "
    "facilitator, no mirror-node call, no settlement and no finality claim. A "
    "result message is never evidence. finality is a caller-supplied claim, "
    "not a verifier-established fact. VERIFIED != SAFE; PASS != SAFE."
)

CANONICALIZATION = {"id": "cg-x402-txkey-canon/1", "version": 1}
NEAR_SCOPE = {
    "fields": ["transactionId"],
    "metric": "levenshtein",
    "distance": 1,
    "on": "raw_not_folded",
    "foldedIntoFormatEquivalence": "cg-x402-txkey-canon/1",
}

NS_PER_SECOND = 1000000000
INT_RE = re.compile(r"^-?[0-9]+$", re.ASCII)
POS_INT_RE = re.compile(r"^[1-9][0-9]*$", re.ASCII)
TS_RE = re.compile(r"^([0-9]{1,19})(?:\.([0-9]{1,9}))?$", re.ASCII)
ISO_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$", re.ASCII
)
HEDERA_ID_RE = re.compile(r"^([0-9]+\.[0-9]+\.[0-9]+)([@-])([0-9]+)([.-])([0-9]{1,9})$", re.ASCII)
EVM_HASH_RE = re.compile(r"^0[xX][0-9a-fA-F]{64}$", re.ASCII)
WS_EDGES = " \t\r\n"

ABSENCE_PATH_STATUSES = [
    "near_entry_present",
    "near_entries_ambiguous",
    "coverage_absent",
    "coverage_malformed",
    "lookup_malformed",
    "finality_undeclared",
    "finality_declared_unfinalized",
    "finality_malformed",
    "absent_within_coverage",
    "read_position_absent",
    "read_position_malformed",
    "absent_after_coverage",
]


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def is_object(v):
    return isinstance(v, dict)


def non_empty(v):
    return isinstance(v, str) and len(v) > 0


def parse_ts(text):
    if not isinstance(text, str):
        return None
    m = TS_RE.match(text)
    if not m:
        return None
    seconds = int(m.group(1))
    frac = (m.group(2) or "").ljust(9, "0")
    return seconds * NS_PER_SECOND + int(frac)


def format_ns(ns):
    negative = ns < 0
    abs_ns = -ns if negative else ns
    return ("-" if negative else "") + str(abs_ns // NS_PER_SECOND) + "." + str(abs_ns % NS_PER_SECOND).zfill(9)


def parse_iso_seconds(text):
    if not isinstance(text, str):
        return None
    m = ISO_RE.match(text)
    if not m:
        return None
    try:
        dt = datetime.datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6)),
            tzinfo=datetime.timezone.utc,
        )
    except ValueError:
        return None
    return calendar.timegm(dt.utctimetuple())


def canonicalize_tx_key(raw):
    raw_text = raw if isinstance(raw, str) else ""
    trimmed = raw_text.strip(WS_EDGES)
    canonical = trimmed
    rule = "trim-only"
    hedera = HEDERA_ID_RE.match(trimmed)
    if hedera:
        canonical = hedera.group(1) + "@" + hedera.group(3) + "." + hedera.group(5)
        rule = "hedera-identity-separators"
    elif EVM_HASH_RE.match(trimmed):
        canonical = "0x" + trimmed[2:].lower()
        rule = "evm-txhash-lowercase"
    return {
        "raw": raw_text,
        "canonical": canonical,
        "folded": canonical != raw_text,
        "ruleId": CANONICALIZATION["id"],
        "ruleVersion": CANONICALIZATION["version"],
        "rule": rule,
    }


def is_edit_distance_one(a, b):
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = 0
        for i in range(la):
            if a[i] != b[i]:
                diffs += 1
                if diffs > 1:
                    return False
        return diffs == 1
    shorter, longer = (a, b) if la < lb else (b, a)
    i = 0
    j = 0
    skipped = False
    while i < len(shorter) and j < len(longer):
        if shorter[i] == longer[j]:
            i += 1
            j += 1
            continue
        if skipped:
            return False
        skipped = True
        j += 1
    return True


def parse_read_position(rp):
    if rp is None:
        return {"status": "absent", "value": None}
    if not is_object(rp):
        return {"status": "malformed", "value": None}
    if not non_empty(rp.get("node")) or parse_iso_seconds(rp.get("at")) is None:
        return {"status": "malformed", "value": None}
    return {"status": "present", "value": {"node": rp["node"], "at": rp["at"]}}


def empty_result(case_id):
    return {
        "caseId": case_id,
        "verdict": "invalid_attempt",
        "action": "reject_input",
        "reason": "invalid_attempt",
        "holdCause": None,
        "settlementOutcome": "unknown",
        "resignPermitted": False,
        "newAuthorizationRequired": False,
        "recommendedNextStep": "fix_input_no_retry",
        "proposedRetry": None,
        "resultTextIgnored": False,
        "legacyGrading": None,
        "balanceStatus": "not_supplied",
        "balanceDelta": None,
        "balanceMatchesAmount": None,
        "railStatus": "not_supplied",
        "railMatchedEntries": 0,
        "railTransactionId": None,
        "railResultCode": None,
        "railBinding": None,
        "railBindingPrint": None,
        "nearEntries": [],
        "nearPrintAudience": "key_supplier_only",
        "nearScope": copy.deepcopy(NEAR_SCOPE),
        "finalityClaim": None,
        "coverageClaim": None,
        "readPosition": None,
        "validUntil": None,
        "coveredThrough": None,
        "coverageMinusValidUntilSeconds": None,
        "conflicts": [],
        "waitCount": 0,
        "waitStatusCounts": {},
        "waitFirstAt": None,
        "waitLastAt": None,
        "waitSpanSeconds": None,
        "waitMaxRetryAfterSeconds": None,
        "waitPolicy": None,
    }


def summarize_wait(inp, out):
    if "waitObservations" not in inp:
        return
    items = inp["waitObservations"]
    if not isinstance(items, list):
        return
    parsed = []
    for item in items:
        if not is_object(item):
            return
        at = parse_iso_seconds(item.get("at"))
        status = item.get("status")
        if at is None or isinstance(status, bool) or not isinstance(status, int):
            return
        retry = None
        if "retryAfterSeconds" in item:
            r = item["retryAfterSeconds"]
            if isinstance(r, bool) or not isinstance(r, int) or r < 0:
                return
            retry = r
        parsed.append({"status": status, "at": at, "atText": item["at"], "retry": retry})
    status_counts = {}
    for row in parsed:
        key = str(row["status"])
        status_counts[key] = status_counts.get(key, 0) + 1
    ordered = sorted(parsed, key=lambda r: r["at"])
    first = ordered[0]
    last = ordered[-1]
    retries = [r["retry"] for r in parsed if r["retry"] is not None]
    out["waitCount"] = len(parsed)
    out["waitStatusCounts"] = status_counts
    out["waitFirstAt"] = first["atText"]
    out["waitLastAt"] = last["atText"]
    out["waitSpanSeconds"] = last["at"] - first["at"]
    out["waitMaxRetryAfterSeconds"] = max(retries) if retries else None


def summarize_policy(inp, out):
    if "waitPolicy" not in inp:
        return
    p = inp["waitPolicy"]
    if (
        is_object(p)
        and isinstance(p.get("pollIntervalSeconds"), int)
        and not isinstance(p.get("pollIntervalSeconds"), bool)
        and p["pollIntervalSeconds"] > 0
        and isinstance(p.get("holdMaxSeconds"), int)
        and not isinstance(p.get("holdMaxSeconds"), bool)
        and p["holdMaxSeconds"] >= 0
        and non_empty(p.get("source"))
    ):
        out["waitPolicy"] = {
            "pollIntervalSeconds": p["pollIntervalSeconds"],
            "holdMaxSeconds": p["holdMaxSeconds"],
            "source": p["source"],
        }


def grade_legacy_row(record):
    row = record if is_object(record) else {}
    recorded = row.get("holdCause") if isinstance(row.get("holdCause"), str) and len(row["holdCause"]) > 0 else None
    legacy_conflated = row.get("reason") == "rail_lookup_unfinalized"
    row_verdict = row.get("verdict") if isinstance(row.get("verdict"), str) else None
    row_reason = row.get("reason") if isinstance(row.get("reason"), str) else None
    if recorded is not None and not legacy_conflated:
        return {
            "gradedAs": recorded,
            "holdCause": recorded,
            "regradePermitted": False,
            "reason": "cause_recorded",
            "rowVerdict": row_verdict,
            "rowReason": row_reason,
        }
    return {
        "gradedAs": "unknown_cause",
        "holdCause": "unknown_cause",
        "regradePermitted": False,
        "reason": (
            "legacy_reason_conflates_undeclared_and_declared_unfinalized"
            if legacy_conflated
            else "cause_not_recorded"
        ),
        "rowVerdict": row_verdict,
        "rowReason": row_reason,
    }


def apply_bound_entry(out, tx, binding, binding_print):
    out["railBinding"] = binding
    out["railBindingPrint"] = binding_print
    consensus = parse_ts(tx.get("consensusTimestamp"))
    result = tx.get("result")
    if consensus is not None and non_empty(result):
        out["railResultCode"] = result
        out["railTransactionId"] = tx.get("transactionId")
        out["railStatus"] = "settled" if result == "SUCCESS" else "landed_failed"


def classify_absence(out, lookup, lookup_present, valid_until_ns):
    if not lookup_present:
        out["railStatus"] = "coverage_absent"
        return
    if not is_object(lookup):
        out["railStatus"] = "lookup_malformed"
        return
    if "finalized" not in lookup:
        out["finalityClaim"] = {"present": False, "value": None, "source": None, "verifiedByChecker": False}
    else:
        raw = lookup["finalized"]
        out["finalityClaim"] = {
            "present": True,
            "value": raw if isinstance(raw, bool) else "invalid",
            "source": "caller",
            "verifiedByChecker": False,
        }
    covered_ns = parse_ts(lookup.get("coveredThroughConsensusTimestamp"))
    if covered_ns is None:
        out["railStatus"] = "lookup_malformed"
        return
    out["coveredThrough"] = format_ns(covered_ns)
    out["coverageMinusValidUntilSeconds"] = format_ns(covered_ns - valid_until_ns)
    out["coverageClaim"] = {"coveredThrough": out["coveredThrough"], "source": "caller"}

    if "finalized" not in lookup:
        out["railStatus"] = "finality_undeclared"
        return
    if not isinstance(lookup["finalized"], bool):
        out["railStatus"] = "finality_malformed"
        return
    if lookup["finalized"] is not True:
        out["railStatus"] = "finality_declared_unfinalized"
        return
    if covered_ns < valid_until_ns:
        out["railStatus"] = "absent_within_coverage"
        return
    rp = parse_read_position(lookup.get("readPosition"))
    if rp["status"] == "absent":
        out["railStatus"] = "read_position_absent"
        return
    if rp["status"] == "malformed":
        out["railStatus"] = "read_position_malformed"
        return
    out["readPosition"] = {"node": rp["value"]["node"], "at": rp["value"]["at"], "source": "caller"}
    out["railStatus"] = "absent_after_coverage"


def evaluate_resign_evidence(inp, case_id=None):
    out = empty_result(case_id)
    if not is_object(inp):
        return out

    if "legacyRow" in inp:
        legacy = grade_legacy_row(inp["legacyRow"])
        out["verdict"] = "legacy_row_not_regradable"
        out["action"] = "hold_legacy_unknown_cause"
        out["reason"] = "unknown_cause"
        out["holdCause"] = "unknown_cause"
        out["settlementOutcome"] = "unknown"
        out["resignPermitted"] = False
        out["newAuthorizationRequired"] = False
        out["recommendedNextStep"] = "treat_as_legacy_unknown_cause_no_regrade"
        out["legacyGrading"] = legacy
        return out

    if isinstance(inp.get("resultText"), str):
        out["resultTextIgnored"] = True
    if inp.get("proposedRetry") in ("same_payload", "fresh_signature"):
        out["proposedRetry"] = inp["proposedRetry"]
    summarize_wait(inp, out)
    summarize_policy(inp, out)

    attempt = inp.get("attempt")
    if (
        not is_object(attempt)
        or not non_empty(attempt.get("purchaseId"))
        or not non_empty(attempt.get("network"))
        or not non_empty(attempt.get("asset"))
        or not non_empty(attempt.get("payer"))
        or POS_INT_RE.match(attempt.get("amount") or "") is None
        or not non_empty(attempt.get("transactionId"))
    ):
        return out
    duration = attempt.get("validDurationSeconds")
    if not isinstance(duration, str) or POS_INT_RE.match(duration) is None or int(duration) > 180:
        out["reason"] = "invalid_attempt"
        return out
    valid_start = parse_ts(attempt.get("validStartTimestamp"))
    if valid_start is None:
        return out
    valid_until_ns = valid_start + int(duration) * NS_PER_SECOND
    amount = int(attempt["amount"])
    out["validUntil"] = format_ns(valid_until_ns)

    # ---- balance evidence ---------------------------------------------------
    balance_status = "not_supplied"
    balance_delta = None
    balance_matches = None
    if "balance" in inp:
        balance = inp["balance"]
        balance_status = "malformed"
        if is_object(balance):
            before = balance.get("before")
            after = balance.get("after")
            before_ok = isinstance(before, str) and INT_RE.match(before) is not None
            after_ok = isinstance(after, str) and INT_RE.match(after) is not None
            bound = balance.get("asset") == attempt["asset"] and balance.get("payer") == attempt["payer"]
            if before_ok and after_ok and bound and int(before) >= 0 and int(after) >= 0:
                delta = int(before) - int(after)
                balance_delta = str(delta)
                balance_matches = delta == amount
                balance_status = "settled" if balance_matches else "not_observed"
    out["balanceStatus"] = balance_status
    out["balanceDelta"] = balance_delta
    out["balanceMatchesAmount"] = balance_matches

    # ---- rail evidence ------------------------------------------------------
    rail_status = "not_supplied"
    matched_entries = 0
    if "rail" in inp:
        rail = inp["rail"]
        rail_status = "malformed"
        if is_object(rail) and isinstance(rail.get("transactions"), list):
            raw_key = attempt["transactionId"]
            key = canonicalize_tx_key(raw_key)
            txs = [
                tx for tx in rail["transactions"]
                if is_object(tx) and non_empty(tx.get("transactionId"))
            ]
            exact_matches = [tx for tx in txs if tx["transactionId"] == raw_key]
            format_matches = [
                tx for tx in txs
                if tx["transactionId"] != raw_key
                and canonicalize_tx_key(tx["transactionId"])["canonical"] == key["canonical"]
            ]
            identity_matches = exact_matches + format_matches
            matched_entries = len(identity_matches)

            if matched_entries > 1:
                binding = "exact" if exact_matches else "format_equivalent"
                rail_status = "ambiguous"
                out["railBinding"] = binding
                out["railBindingPrint"] = {
                    "rawKey": raw_key,
                    "canonicalKey": key["canonical"],
                    "canonicalization": {"id": CANONICALIZATION["id"], "version": CANONICALIZATION["version"]},
                    "copies": [
                        {
                            "transactionId": tx["transactionId"],
                            "canonical": canonicalize_tx_key(tx["transactionId"])["canonical"],
                        }
                        for tx in identity_matches
                    ],
                    "rawAndCanonicalPrinted": True,
                    "silentNormalization": False,
                    "everyCopyFlagged": True,
                }
            elif matched_entries == 1:
                tx = identity_matches[0]
                if len(exact_matches) == 1:
                    apply_bound_entry(out, tx, "exact", None)
                else:
                    apply_bound_entry(
                        out,
                        tx,
                        "format_equivalent",
                        {
                            "rawKey": raw_key,
                            "canonicalKey": key["canonical"],
                            "rawEntryId": tx["transactionId"],
                            "canonicalEntryId": canonicalize_tx_key(tx["transactionId"])["canonical"],
                            "canonicalization": {
                                "id": CANONICALIZATION["id"],
                                "version": CANONICALIZATION["version"],
                            },
                            "rawAndCanonicalPrinted": True,
                            "silentNormalization": False,
                        },
                    )
                rail_status = out["railStatus"]
            else:
                near = [tx for tx in txs if is_edit_distance_one(raw_key, tx["transactionId"])]
                out["nearEntries"] = [
                    {"transactionId": tx["transactionId"], "distance": 1} for tx in near
                ]
                if len(near) == 1:
                    rail_status = "near_entry_present"
                elif len(near) > 1:
                    rail_status = "near_entries_ambiguous"
                else:
                    classify_absence(
                        out, rail.get("lookup"), "lookup" in rail, valid_until_ns
                    )
                    rail_status = out["railStatus"]
    out["railStatus"] = rail_status
    out["railMatchedEntries"] = matched_entries

    # ---- conflict and decision ---------------------------------------------
    conflicts = []
    if balance_status == "malformed":
        conflicts.append("balance_malformed")
    if rail_status == "malformed":
        conflicts.append("rail_malformed")
    if balance_status == "settled" and rail_status == "absent_after_coverage":
        conflicts.append("balance_settled_vs_rail_absent_after_coverage")
    if balance_status == "settled" and rail_status == "landed_failed":
        conflicts.append("balance_settled_vs_rail_landed_failed")
    if balance_status == "settled" and rail_status == "ambiguous":
        conflicts.append("balance_settled_vs_rail_ambiguous")
    out["conflicts"] = conflicts

    if conflicts:
        out["verdict"] = "evidence_conflict"
        out["action"] = "hold_conflict"
        out["reason"] = conflicts[0]
        out["holdCause"] = conflicts[0]
        out["settlementOutcome"] = "unknown"
        out["resignPermitted"] = False
        out["newAuthorizationRequired"] = False
        out["recommendedNextStep"] = "manual_reconcile_no_retry"
        return out

    if rail_status == "settled" or balance_status == "settled":
        out["verdict"] = "settled_confirmed"
        out["action"] = "stop_settled"
        out["reason"] = "rail_success_bound" if rail_status == "settled" else "balance_delta_match"
        out["settlementOutcome"] = "settled"
        out["resignPermitted"] = False
        out["newAuthorizationRequired"] = False
        out["recommendedNextStep"] = "treat_as_paid_reconcile_delivery"
        return out

    if rail_status == "landed_failed":
        out["verdict"] = "landed_failed"
        out["action"] = "new_authorization_required"
        out["reason"] = "rail_result_failed"
        out["settlementOutcome"] = "landed_failed"
        out["resignPermitted"] = True
        out["newAuthorizationRequired"] = True
        out["recommendedNextStep"] = "fresh_authorization_after_recording_failed_tx"
        return out

    if rail_status == "absent_after_coverage" and balance_status != "settled":
        out["verdict"] = "not_landed_proven_per_caller_claim"
        out["action"] = "retry_never_landed"
        out["reason"] = "rail_absent_after_coverage_under_caller_finality_claim"
        out["settlementOutcome"] = "not_landed"
        out["resignPermitted"] = True
        out["newAuthorizationRequired"] = True
        out["recommendedNextStep"] = "fresh_authorization_with_new_validity_window"
        return out

    out["verdict"] = "pending_unknown"
    out["action"] = "hold_unknown"
    out["settlementOutcome"] = "unknown"
    out["resignPermitted"] = False
    out["newAuthorizationRequired"] = False
    out["recommendedNextStep"] = "hold_reservation_and_reconcile"

    by_rail = {
        "near_entry_present": ("rail_near_entry_present", "near_entry_present"),
        "near_entries_ambiguous": ("rail_near_entries_ambiguous", "near_entries_ambiguous"),
        "absent_within_coverage": ("rail_absent_within_coverage", "coverage_short"),
        "coverage_absent": ("rail_coverage_absent", "coverage_absent"),
        "lookup_malformed": ("rail_lookup_malformed", "lookup_malformed"),
        "finality_undeclared": ("rail_finality_undeclared", "finality_undeclared"),
        "finality_declared_unfinalized": (
            "rail_finality_declared_unfinalized",
            "finality_declared_unfinalized",
        ),
        "finality_malformed": ("rail_finality_malformed", "finality_malformed"),
        "read_position_absent": ("rail_read_position_absent", "read_position_absent"),
        "read_position_malformed": ("rail_read_position_malformed", "read_position_malformed"),
        "ambiguous": (
            "rail_format_equivalent_ambiguous"
            if out["railBinding"] == "format_equivalent"
            else "rail_ambiguous",
            "rail_ambiguous",
        ),
        "malformed": ("rail_malformed", "rail_malformed"),
    }
    if rail_status in by_rail:
        out["reason"], out["holdCause"] = by_rail[rail_status]
    elif balance_status == "malformed":
        out["reason"] = "balance_malformed"
        out["holdCause"] = "balance_malformed"
    elif balance_status == "not_observed" and rail_status == "not_supplied":
        out["reason"] = "balance_not_observed_no_rail_coverage"
        out["holdCause"] = "balance_not_observed"
    elif out["resultTextIgnored"]:
        out["reason"] = "result_text_not_evidence"
        out["holdCause"] = "result_text_only"
    else:
        out["reason"] = "no_money_evidence"
        out["holdCause"] = "no_money_evidence"
    return out


def branch_summary(report):
    rows_by_rail_status = {}
    rows_by_hold_cause = {}
    absence_claims = 0
    with_near_entry = 0
    for c in report.get("cases") or []:
        r = c.get("result") or {}
        rs = r.get("railStatus")
        if isinstance(rs, str):
            rows_by_rail_status[rs] = rows_by_rail_status.get(rs, 0) + 1
        hc = r.get("holdCause")
        if isinstance(hc, str):
            rows_by_hold_cause[hc] = rows_by_hold_cause.get(hc, 0) + 1
        if rs in ABSENCE_PATH_STATUSES:
            absence_claims += 1
            if rs in ("near_entry_present", "near_entries_ambiguous"):
                with_near_entry += 1
    return {
        "scope": copy.deepcopy(NEAR_SCOPE),
        "absenceClaims": absence_claims,
        "absenceClaimsWithNearEntry": with_near_entry,
        "nearBranchRatio": str(with_near_entry) + "/" + str(absence_claims),
        "rowsByRailStatus": rows_by_rail_status,
        "rowsByHoldCause": rows_by_hold_cause,
        "audienceNote": (
            "Near-entry ids are printed per case to the party who supplied the search key only. "
            "This summary carries counts and the pinned scope only."
        ),
    }


def run_packet(packet):
    vectors = packet.get("vectors") if isinstance(packet, dict) and isinstance(packet.get("vectors"), list) else []
    cases = []
    passed = 0
    for vector in vectors:
        actual = evaluate_resign_evidence(vector.get("input"), vector.get("id"))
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
    if "--packet" not in argv:
        print("usage: x402_resign_evidence_v03.py --packet <path>", file=sys.stderr)
        return 2
    idx = argv.index("--packet")
    if idx + 1 >= len(argv):
        print("usage: x402_resign_evidence_v03.py --packet <path>", file=sys.stderr)
        return 2
    try:
        with open(argv[idx + 1], "r", encoding="utf-8") as handle:
            packet = json.load(handle)
    except Exception as exc:
        print("x402-resign-evidence-v03: cannot read packet: " + str(exc), file=sys.stderr)
        return 2
    report = run_packet(packet)
    print(canonical_json(report))
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
