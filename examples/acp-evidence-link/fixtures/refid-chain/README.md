# Synthetic refId-chain fixture (ACP #340)

Unsigned, synthetic test data for CoreGuard `CG-ACP-340-DIGEST-BASIS/1`. Not
issued by Prokura. No signatures are claimed.

- `chain-export.json` carries two records: `dec-acp340-chain-0001` (`kind: "pay"`,
  `decision: "allow"`, 24.00 USD) and `exec-acp340-chain-0001`
  (`kind: "execution"`) whose `refId` resolves to the decision record.
- `vector-refid-chain.json` is an `acp-evidence-links/v1` shaped vector whose
  `evidence.record_digest` is SHA-256 over the exact carried bytes of
  `chain-export.json` (`exact-wire-bytes`). Its `receipt_id` is the internal
  execution record hash (no `sha256:` prefix), which `resolveNachweisExport`
  resolves through the VAR/1 §8 chain.
- Both records' `hash` fields recompute with `CG-PROFILE-NACHWEIS/2`
  `recordHash` from the package in this repository.

Run the rows offline:

```text
node examples/acp-evidence-link/run-digest-basis.mjs
node --test test/integrations/acp-340-digest-basis.test.mjs
```

Boundary: offline consistency only. `VERIFIED != SAFE`; `PASS != SAFE`.
