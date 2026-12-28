#!/usr/bin/env python3
"""Deterministic offline mutation runner for AIGov issue #392.

Builds a fixed set of ZIP mutations from the public synthetic demo bundle,
runs the real Rust offline verifier (verify_audit_export_bundle_once --json)
with the published demo public trust store, and writes one JSON report.

No network, no private keys, no customer data, no live service. Standard
library only. Usage:

  python3 examples/aigov-issue-392/run_verifier_mutations.py \
    --verifier /tmp/aigov-core/rust/target/debug/verify_audit_export_bundle_once \
    --fixture /tmp/aigov-core/examples/signed-audit-export-bundle/demo.valid.zip \
    --trust /tmp/aigov-core/examples/signed-audit-export-bundle/trust-demo.json \
    --out examples/aigov-issue-392/mutation-results.json
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import tempfile
import time
import warnings
import zipfile

DT = (2026, 11, 29, 9, 32, 0)
SENTINEL = "CG_ISSUE_392_SENTINEL_DO_NOT_LOG"
NESTED_100000 = "[" * 100000 + "0" + "]" * 100000


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(path.read_bytes())


def run_version(cmd):
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=10)
        return out.strip().splitlines()[0] if out.strip() else None
    except Exception:
        return None


def build_zip(path, entries):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zout:
            for name, data in entries:
                zi = zipfile.ZipInfo(name, date_time=DT)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o600 << 16
                zout.writestr(zi, data)
    return path


def load_fixture(fixture):
    with zipfile.ZipFile(fixture) as zin:
        entries = [(info.filename, zin.read(info)) for info in zin.infolist()]
    manifest_bytes = next(data for name, data in entries if name == "manifest.json")
    manifest = json.loads(manifest_bytes)
    return entries, manifest_bytes, manifest


def manifest_bytes(obj):
    return json.dumps(obj, sort_keys=False).encode("utf-8")


def append_manifest_field(manifest_text, field, raw_json):
    text = manifest_text.rstrip()
    if not text.endswith("}"):
        raise ValueError("manifest is not a JSON object")
    body = text[:-1].rstrip()
    if body.endswith("{"):
        return (body + '"' + field + '": ' + raw_json + "}").encode("utf-8")
    return (body + ',\n  "' + field + '": ' + raw_json + "\n}").encode("utf-8")


def build_cases(tmp, fixture, entries, manifest_raw, manifest):
    def rebuilt(name, replace=None, extra=None):
        replace = replace or {}
        out = []
        for name_in, data in entries:
            if name_in in replace:
                data = replace[name_in]
            out.append((name_in, data))
        if extra:
            out.extend(extra)
        return build_zip(pathlib.Path(tmp) / (name + ".zip"), out)

    cases = []

    def add(name, path, expected):
        cases.append((name, pathlib.Path(path), expected))

    add("intact", fixture, {"exit_code": 0, "overall_status": "success", "failure_codes": []})
    add(
        "missing_manifest",
        build_zip(
            pathlib.Path(tmp) / "missing_manifest.zip",
            [(name, data) for name, data in entries if name != "manifest.json"],
        ),
        {
            "exit_code": 1,
            "overall_status": "incomplete_manifest",
            "failure_codes": ["manifest_missing"],
            "failure_stages": ["manifest"],
        },
    )
    add(
        "manifest_invalid_json",
        rebuilt("manifest_invalid_json", {"manifest.json": b'{"schema_version":'}),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    add(
        "manifest_empty",
        rebuilt("manifest_empty", {"manifest.json": b""}),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    add(
        "manifest_json_array",
        rebuilt("manifest_json_array", {"manifest.json": b"[]"}),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    missing_run = dict(manifest)
    missing_run.pop("run_id")
    add(
        "manifest_missing_run_id",
        rebuilt("manifest_missing_run_id", {"manifest.json": manifest_bytes(missing_run)}),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    wrong_schema = dict(manifest)
    wrong_schema["schema_version"] = "aigov.audit_export_bundle.v2"
    add(
        "manifest_wrong_schema_version",
        rebuilt("manifest_wrong_schema_version", {"manifest.json": manifest_bytes(wrong_schema)}),
        {
            "exit_code": 1,
            "overall_status": "unsupported_schema_version",
            "failure_codes": ["unsupported_bundle_schema", "canonical_bundle_digest_mismatch"],
        },
    )
    unknown = dict(manifest)
    unknown["x_unknown"] = "value"
    add(
        "manifest_unknown_field",
        rebuilt("manifest_unknown_field", {"manifest.json": manifest_bytes(unknown)}),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    raw_text = manifest_raw.decode("utf-8")
    add(
        "manifest_nested_100",
        rebuilt(
            "manifest_nested_100",
            {"manifest.json": append_manifest_field(raw_text, "x_deep", "[" * 100 + "0" + "]" * 100)},
        ),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "manifest_nested_100000",
        rebuilt(
            "manifest_nested_100000",
            {"manifest.json": append_manifest_field(raw_text, "x_deep", NESTED_100000)},
        ),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "manifest_1mb_unknown_field",
        rebuilt(
            "manifest_1mb_unknown_field",
            {"manifest.json": append_manifest_field(raw_text, "x_padding", '"' + "A" * (1024 * 1024) + '"')},
        ),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "manifest_secret_sentinel_unknown_field",
        rebuilt(
            "manifest_secret_sentinel_unknown_field",
            {"manifest.json": append_manifest_field(raw_text, "x_probe", '"' + SENTINEL + '"')},
        ),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "manifest_secret_sentinel_in_invalid_json",
        rebuilt(
            "manifest_secret_sentinel_in_invalid_json",
            {"manifest.json": ('{"token":"' + SENTINEL + '"').encode("utf-8")},
        ),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    add(
        "duplicate_manifest_valid_last",
        rebuilt("duplicate_manifest_valid_last", extra=[("manifest.json", manifest_raw)]),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "duplicate_manifest_invalid_last",
        rebuilt("duplicate_manifest_invalid_last", extra=[("manifest.json", b"{invalid")]),
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["manifest_parse_error"]},
    )
    add(
        "dotslash_manifest",
        build_zip(
            pathlib.Path(tmp) / "dotslash_manifest.zip",
            [("./manifest.json" if name == "manifest.json" else name, data) for name, data in entries],
        ),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "traversal_manifest",
        build_zip(
            pathlib.Path(tmp) / "traversal_manifest.zip",
            [("../manifest.json" if name == "manifest.json" else name, data) for name, data in entries],
        ),
        {"exit_code": 1, "overall_status": "incomplete_manifest", "failure_codes": ["manifest_missing"]},
    )
    add(
        "extra_unlisted_file",
        rebuilt("extra_unlisted_file", extra=[("extra/unlisted.txt", b"hello extra")]),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "extra_8mb_unlisted_entry",
        rebuilt("extra_8mb_unlisted_entry", extra=[("bomb.bin", b"\0" * (8 * 1024 * 1024))]),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    add(
        "extra_1000_unlisted_entries",
        rebuilt("extra_1000_unlisted_entries", extra=[(f"extra/e{i}.txt", b"x") for i in range(1000)]),
        {"exit_code": 0, "overall_status": "success", "failure_codes": []},
    )
    trunc = pathlib.Path(tmp) / "zip_truncated.zip"
    trunc.write_bytes(fixture.read_bytes()[:-100])
    add(
        "zip_truncated",
        trunc,
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["zip_invalid"]},
    )
    not_zip = pathlib.Path(tmp) / "zip_not_a_zip.zip"
    not_zip.write_bytes(b"not a zip file at all")
    add(
        "zip_not_a_zip",
        not_zip,
        {"exit_code": 1, "overall_status": "signature_invalid", "failure_codes": ["zip_invalid"]},
    )
    return cases


def git_revision(fixture):
    directory = fixture.parent
    try:
        rev = subprocess.check_output(
            ["git", "-C", str(directory), "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "-C", str(directory), "status", "--porcelain"], text=True, stderr=subprocess.DEVNULL
            ).strip()
        )
        return rev, dirty
    except Exception:
        return None, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", required=True, type=pathlib.Path)
    parser.add_argument("--fixture", required=True, type=pathlib.Path)
    parser.add_argument("--trust", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()

    verifier = args.verifier.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    trust_path = args.trust.resolve(strict=True)
    trust = trust_path.read_text(encoding="utf-8")
    entries, manifest_raw, manifest = load_fixture(fixture)
    revision, dirty = git_revision(fixture)

    env = dict(os.environ)
    env["AIGOV_POLICY_TRUST_ED25519_JSON"] = trust
    rows = []
    with tempfile.TemporaryDirectory(prefix="aigov-392-mutations-") as tmp:
        cases = build_cases(tmp, fixture, entries, manifest_raw, manifest)
        for name, path, expected in cases:
            data = path.read_bytes()
            try:
                with zipfile.ZipFile(path) as zin:
                    infos = zin.infolist()
                    uncompressed_bytes = sum(info.file_size for info in infos)
                    entry_count = len(infos)
            except zipfile.BadZipFile:
                uncompressed_bytes = None
                entry_count = None
            started = time.perf_counter()
            timed_out = False
            proc = None
            try:
                proc = subprocess.run(
                    [str(verifier), "--json", str(path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env=env,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            result = None
            parse_error = None
            if proc is not None and proc.stdout.strip():
                try:
                    result = json.loads(proc.stdout)
                except Exception as exc:
                    parse_error = str(exc)
            failure_codes = [f.get("code") for f in (result or {}).get("failures", [])]
            failure_stages = [f.get("stage") for f in (result or {}).get("failures", [])]
            stderr = proc.stderr.strip() if proc is not None else ""
            stdout = proc.stdout if proc is not None else ""
            sentinel_echoed = SENTINEL in stdout or SENTINEL in stderr
            row = {
                "case": name,
                "zip_bytes": len(data),
                "zip_sha256": sha256_bytes(data),
                "uncompressed_bytes": uncompressed_bytes,
                "zip_entries": entry_count,
                "exit_code": None if proc is None else proc.returncode,
                "elapsed_ms_observed": elapsed_ms,
                "timed_out": timed_out,
                "stderr": stderr,
                "failure_codes": failure_codes,
                "failure_stages": failure_stages,
                "result": result,
                "expected": expected,
                "matches_expected": (
                    proc is not None
                    and proc.returncode == expected["exit_code"]
                    and result is not None
                    and result.get("overall_status") == expected["overall_status"]
                    and failure_codes == expected["failure_codes"]
                ),
                "sentinel_probe": "secret_sentinel" in name,
                "sentinel_echoed": sentinel_echoed if "secret_sentinel" in name else None,
            }
            if parse_error:
                row["stdout_parse_error"] = parse_error
            rows.append(row)

    report = {
        "schema": "coreguard.aigov-issue-392.verifier-mutations.v1",
        "target_repo": "AIGovDev/aigov-core",
        "target_revision": revision,
        "target_working_tree_dirty": dirty,
        "verifier": {
            "path_basename": verifier.name,
            "sha256": sha256_file(verifier),
        },
        "fixture": {
            "name": "examples/signed-audit-export-bundle/demo.valid.zip",
            "sha256": sha256_file(fixture),
            "bytes": fixture.stat().st_size,
        },
        "trust": {
            "name": "examples/signed-audit-export-bundle/trust-demo.json",
            "sha256": sha256_file(trust_path),
            "public_demo_trust_only": True,
        },
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": run_version(["rustc", "--version"]),
            "cargo": run_version(["cargo", "--version"]),
            "openssl": run_version(["openssl", "version"]),
            "network": "not used",
            "keys": "none beyond the published demo public trust store",
            "timeout_seconds_per_case": 10,
            "mutations_are_deterministic_zip_bytes": True,
        },
        "boundary": (
            "Offline single-bundle verifier rows on the public synthetic demo bundle and demo public "
            "trust store only. No customer data, no private keys, no network service, no wider "
            "completeness or physical-effect claim. VERIFIED != SAFE; PASS != SAFE."
        ),
        "all_expected": all(row["matches_expected"] for row in rows),
        "case_count": len(rows),
        "cases": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    summary = {
        "schema": report["schema"],
        "target_revision": report["target_revision"],
        "case_count": len(rows),
        "all_expected": report["all_expected"],
        "failures_to_expected": [r["case"] for r in rows if not r["matches_expected"]],
        "sentinel_echoed_any": any(r.get("sentinel_echoed") for r in rows),
    }
    print(json.dumps(summary, indent=2))
    return 0 if report["all_expected"] and not any(r.get("sentinel_echoed") for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
