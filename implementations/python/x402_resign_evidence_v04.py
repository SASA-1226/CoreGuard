#!/usr/bin/env python3
"""
x402_resign_evidence_v04.py — CG-X402-RESIGN-EVIDENCE/1, packet cut v0.4,
Python leg.

Mirror of packages/x402/resign-evidence-v04.mjs. Additive over v0.3:
searched-key digest beside the near-entry denominator, and a fold
counterfactual over the same pinned near scope. Offline, caller-supplied
money-side evidence only. VERIFIED != SAFE; PASS != SAFE.

Usage:
    python3 implementations/python/x402_resign_evidence_v04.py --packet spec/x402-resign-evidence-v0.4.json
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from x402_resign_evidence_v03 import (  # noqa: E402
    ABSENCE_PATH_STATUSES,
    CANONICALIZATION,
    NEAR_SCOPE,
    SPEC,
    branch_summary as branch_summary_v03,
    canonical_json,
    canonicalize_tx_key,
    copy,
    evaluate_resign_evidence as evaluate_v03,
    grade_legacy_row,
    is_edit_distance_one,
    is_object,
)

PACKET_ID = "x402-resign-evidence-v0.4"
BOUNDARY = (
    "Caller-supplied money-side evidence only. No network, no signer, no "
    "facilitator, no mirror-node call, no settlement and no finality claim. A "
    "result message is never evidence. finality is a caller-supplied claim, "
    "not a verifier-established fact. VERIFIED != SAFE; PASS != SAFE."
)
SEARCH_KEY_DIGEST = {
    "id": "cg-x402-searched-key-digest/1",
    "version": 1,
    "hash": "sha256",
    "input": "raw_transactionId",
    "encoding": "utf-8",
    "domainSeparator": "cg-x402-searched-key-digest/1\x00",
    "recompute": "lowercase hex sha256 over utf8(domainSeparator + raw_transactionId)",
}


def searched_key_digest(raw):
    if not isinstance(raw, str):
        return None
    data = (SEARCH_KEY_DIGEST["domainSeparator"] + raw).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def near_branch(key, tx_ids):
    count = sum(1 for tx_id in tx_ids if is_edit_distance_one(key, tx_id))
    if count == 1:
        branch = "near_entry_present"
    elif count > 1:
        branch = "near_entries_ambiguous"
    else:
        branch = "absence_path"
    return {"count": count, "branch": branch}


def evaluate_resign_evidence(inp, case_id=None):
    out = evaluate_v03(inp, case_id)
    attempt = inp.get("attempt") if is_object(inp) and is_object(inp.get("attempt")) else None
    raw_key = None
    if attempt and isinstance(attempt.get("transactionId"), str) and len(attempt["transactionId"]) > 0:
        raw_key = attempt["transactionId"]
    out["searchedKeyDigest"] = None if raw_key is None else searched_key_digest(raw_key)
    out["foldCounterfactual"] = None

    rail = inp.get("rail") if is_object(inp) else None
    if (
        raw_key is not None
        and isinstance(out.get("railStatus"), str)
        and out["railStatus"] in ABSENCE_PATH_STATUSES
        and is_object(rail)
        and isinstance(rail.get("transactions"), list)
    ):
        tx_ids = [
            tx["transactionId"]
            for tx in rail["transactions"]
            if is_object(tx) and isinstance(tx.get("transactionId"), str) and len(tx["transactionId"]) > 0
        ]
        raw = near_branch(raw_key, tx_ids)
        canonical_key = canonicalize_tx_key(raw_key)["canonical"]
        canonical_ids = [canonicalize_tx_key(tx_id)["canonical"] for tx_id in tx_ids]
        canonical = near_branch(canonical_key, canonical_ids)
        out["foldCounterfactual"] = {
            "canonicalization": {"id": CANONICALIZATION["id"], "version": CANONICALIZATION["version"]},
            "searchedKeyDigest": out["searchedKeyDigest"],
            "canonicalKeyDigest": (
                out["searchedKeyDigest"] if canonical_key == raw_key else searched_key_digest(canonical_key)
            ),
            "rawNearCount": raw["count"],
            "canonicalNearCount": canonical["count"],
            "rawBranch": raw["branch"],
            "canonicalBranch": canonical["branch"],
            "foldWouldMoveBetweenBranches": raw["branch"] != canonical["branch"],
        }
    return out


def branch_summary(report):
    base = branch_summary_v03(report)
    groups = {}
    digest_rows = 0
    checked = 0
    raw_near_rows = 0
    canonical_near_rows = 0
    moved = 0

    for c in report.get("cases") or []:
        r = c.get("result") or {}
        digest = r.get("searchedKeyDigest")
        if isinstance(digest, str):
            digest_rows += 1
        if (
            isinstance(digest, str)
            and isinstance(r.get("railStatus"), str)
            and r["railStatus"] in ABSENCE_PATH_STATUSES
        ):
            current = groups.setdefault(
                digest,
                {
                    "searchedKeyDigest": digest,
                    "absenceClaims": 0,
                    "absenceClaimsWithNearEntry": 0,
                },
            )
            current["absenceClaims"] += 1
            if r["railStatus"] in ("near_entry_present", "near_entries_ambiguous"):
                current["absenceClaimsWithNearEntry"] += 1
        cf = r.get("foldCounterfactual")
        if is_object(cf):
            checked += 1
            if cf.get("rawNearCount", 0) > 0:
                raw_near_rows += 1
            if cf.get("canonicalNearCount", 0) > 0:
                canonical_near_rows += 1
            if cf.get("foldWouldMoveBetweenBranches") is True:
                moved += 1

    by_searched_key = []
    for digest in sorted(groups.keys()):
        g = groups[digest]
        by_searched_key.append(
            {
                **g,
                "nearBranchRatio": str(g["absenceClaimsWithNearEntry"]) + "/" + str(g["absenceClaims"]),
            }
        )
    grouped_absence = sum(g["absenceClaims"] for g in by_searched_key)
    grouped_near = sum(g["absenceClaimsWithNearEntry"] for g in by_searched_key)

    return {
        **base,
        "denominatorBasis": copy.deepcopy(SEARCH_KEY_DIGEST),
        "searchedKeyDigestRows": digest_rows,
        "groupedAbsenceClaims": grouped_absence,
        "groupedAbsenceClaimsWithNearEntry": grouped_near,
        "denominatorReconciles": (
            grouped_absence == base["absenceClaims"]
            and grouped_near == base["absenceClaimsWithNearEntry"]
        ),
        "bySearchedKey": by_searched_key,
        "foldCounterfactual": {
            "canonicalization": {"id": CANONICALIZATION["id"], "version": CANONICALIZATION["version"]},
            "rowsChecked": checked,
            "rawNearRows": raw_near_rows,
            "canonicalNearRows": canonical_near_rows,
            "rowsThatWouldMove": moved,
            "rule": (
                "Same pinned near scope measured on raw key vs raw entries, and on the "
                "cg-x402-txkey-canon/1 canonical key vs cg-x402-txkey-canon/1 canonical "
                "entries; identity binding unchanged."
            ),
        },
        "audienceNote": (
            "Near-entry ids are printed per case to the party who supplied the search key only. "
            "This summary carries counts, the searched-key digest per group and the pinned scope; "
            "it carries no raw search key."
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
        print("usage: x402_resign_evidence_v04.py --packet <path>", file=sys.stderr)
        return 2
    idx = argv.index("--packet")
    if idx + 1 >= len(argv):
        print("usage: x402_resign_evidence_v04.py --packet <path>", file=sys.stderr)
        return 2
    try:
        with open(argv[idx + 1], "r", encoding="utf-8") as handle:
            packet = json.load(handle)
    except Exception as exc:
        print("x402-resign-evidence-v04: cannot read packet: " + str(exc), file=sys.stderr)
        return 2
    report = run_packet(packet)
    print(canonical_json(report))
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
