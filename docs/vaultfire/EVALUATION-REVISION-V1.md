# Model A evaluation revision v1 — external-input contract (pointer)

The separately pinned evaluation revision for Vaultfire Model A lives in
[`examples/vaultfire-model-a-eval-v1/`](../../examples/vaultfire-model-a-eval-v1/README.md).
This page points to the deliverables; it does not restate them.

- `external-input-schema-v1.json` — versioned external-input contract
  (artifact roles, required fields, types, canonical encoding/hash rules,
  binding rules, and the separately held expected-outcome table shape).
- `case-mapping-v1.json` — one-to-one mapping of the frozen 34-case suite to
  evidence case IDs.
- `report-schema-v1.json` — actual-decision report schema; example in
  `report-example-v1.json`.
- `EVALUATION_REVISION.md` — baseline pin, separate revision pin and
  boundaries.
- `REGRESSION.md` — reproducible commands and required regressions.
- `pipeline.mjs` — intake, schema validation, deterministic evaluation,
  evidence freeze manifest and freeze verify/reproduce commands. It checks
  raw-byte SHA-256 pins before parsing (including strict base64 transport),
  validates against the published input schema, freezes exact bytes and the
  report, and preserves `NOT_EVALUATED` accounting.

The frozen baseline `examples/vaultfire-model-a/` (manifest pin
`sha256:30a9d2dd525dc593f01ade5a300d1f3572990ea8d1dd49b88c38201f8412ffff`)
is unchanged. The evaluation revision never reads baseline `bundle.json`,
baseline `receiver-expectations.json`, or any expected-outcome table. Missing
or invalid receiver input fails closed; unexecuted cases stay `NOT_EVALUATED`;
mismatches and unevaluated cases are preserved by comparison. All three
evaluators enforce the same strict Ed25519 raw-key/signature format, share one
replay state across the 34 cases (with optional `--replay-store` persistence),
verify the explicitly pinned evaluation revision manifest, and are validated
against the report schema; Go is mandatory in the dedicated CI job.

The receiver fixture pin communicated by Vaultfire
(`sha256:a89353aba4adf0ac1f540e0b0dcf4e542a7f3717152e5c1112498eece95845e6`)
has no accompanying bytes in this repository. Run `pipeline.mjs intake` and
`pipeline.mjs evaluate` on the supplied fixture bytes before claiming any
intake, validation, evaluation or evidence freeze against that pin.

Status: synthetic/offline, PROPOSED, NOT JOINTLY APPROVED. No partnership,
investment, approval, payment or publication is claimed or agreed.
