# AER-1 Reciprocal Test Package (CoreGuard)

A small, reproducible package Brennan (or any reviewer) can run locally to verify:
- AER-1 v1.6.2 corpus integrity + CoreGuard runner evaluation (0 NOT_CHECKED by runner).
- 20 CoreGuard-side reciprocal fixtures (authorization/execution/UNKNOWN/replay/conflict/tamper/anchor) with expected outcomes.

## Run (one command)

```text
npm ci
node scripts/aer1-reciprocal.mjs --out interop/aer1-reciprocal/latest-run
```

Exit code: `0` = all checks passed, `1` = any failure.

## Outputs
- `interop/aer1-reciprocal/latest-run/report.json` (machine-readable)
- `interop/aer1-reciprocal/latest-run/report.md` (human-readable)

## Published report (2026-12-28)

Reference run for this package:
- `interop/aer1-reciprocal/latest-run/report.json` (machine-readable)
- `interop/aer1-reciprocal/latest-run/report.md` (human-readable)

Canonical corpus digest: `sha256:90adb2fa49d6c5552c3884b18b34f66d1a00ec31414e551c5b7357276903b05d`.
All 20 fixtures pass; `notEvaluatedVectors` is 0. Run-to-run differences are
limited to fixture timings, the `generated_at` timestamp, and the Node version
string. Every other value is deterministic.

## What this does NOT require
- No external database.
- No external service.
- No CoreGuard hosted environment.

It uses local temp SQLite files only.

## Boundaries (honest)
- PASS means the fixtures matched expected outcomes in this run.
- Not a production-readiness claim.
- Not an external security audit.
- Not blanket AER-1 conformance certification beyond the cited corpus/runner evidence.
- External security audit: NOT_PERFORMED.
- Distributed replay: NOT_BUILT.
- Production KMS/key lifecycle: NOT_BUILT/PARTIAL.
- Paid customer/commercial validation: NOT_PROVEN.
