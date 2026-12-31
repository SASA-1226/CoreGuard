# CG-ZK/1 HTTP surface v0.1

**Status:** IMPLEMENTED AS REFERENCE PRODUCTION SURFACE · **zkClaim:** NONE · **proofBackend:** NOT_BUILT · **reviewStatus:** ABSENT

The reference implementation is `packages/zk-privacy/service/api.mjs`, with SQLite storage in `packages/zk-privacy/service/api-store.mjs` and a CLI wrapper at `scripts/zk-api-stub.mjs`. The script path is historical; the surface now has bearer API-key authentication, SQLite persistence, key lifecycle, per-key rate limits, retention and subject deletion.

The review gate is explicit: `zkClaim` stays `NONE`, `proofBackend` stays `NOT_BUILT` and `l4Claimable` stays `false` until an independent review exists (`GAP-REVIEW`). No code path in this surface can return another value for `zkClaim` or upgrade a verdict above `NOT_PROVEN`.

## Operations

### GET /v1/health (public)

Returns the scope, not a capability. It is the only unauthenticated data-free probe.

```json
{
  "protocol": "CG-ZK/1",
  "protocolVersion": "0.1",
  "status": "RESEARCH",
  "zkClaim": "NONE",
  "proofBackend": "NOT_BUILT",
  "l4Claimable": false,
  "reviewStatus": "ABSENT",
  "auth": "bearer-api-key",
  "persistence": "sqlite",
  "rateLimit": { "windowSeconds": 60, "maxRequestsPerKey": 60 },
  "operations": ["POST /v1/seal", "POST /v1/verify"],
  "families": ["PRIVATE_EXECUTION_VERIFICATION", "PRIVATE_SPENDING_LIMITS", "PRIVATE_AGENT_AUTHORIZATION"],
  "privacyModes": ["SELECTIVE_PRIVACY", "FULL_PRIVATE_EXECUTION", "ADAPTIVE_PRIVACY"],
  "proofSystems": ["GROTH16", "PLONK_HALO2", "STARK", "SIGMA_PSL_MODP14"],
  "limits": ["..."]
}
```

### Authentication, keys and rate limits

Every operation except `GET /v1/health` and the unknown-route `404` requires `Authorization: Bearer <apiKey>`.

- **Keys:** API keys authenticate callers. They are not signing keys: sealing binds a claim, it does not sign a proof or prove authorship. Keys are created with scopes from `seal`, `verify`, `read`, `delete`, an optional expiry and a per-key rate limit. The plaintext key is returned once at creation; only a tagged SHA-256 hash is stored. Revocation is persisted and effective immediately.
- **Key CLI:**
  - `node scripts/zk-api-stub.mjs --store <path> --create-key --label <name> [--scopes seal,verify,read,delete] [--rate-limit 60] [--expires-days 90]`
  - `node scripts/zk-api-stub.mjs --store <path> --list-keys` (never returns keys or hashes)
  - `node scripts/zk-api-stub.mjs --store <path> --revoke-key <keyId> --reason <text>`
- **Bootstrap:** when serving with `ZK_API_KEY` set, the value is hashed and registered idempotently. It is never printed or stored in plaintext.
- **Rate limit:** per-key fixed window, default 60 requests per 60 seconds. Over the limit returns `429` with `code: "RATE_LIMITED"`, `retryAfterSeconds`, and a `Retry-After` header. Repeated authentication failures are throttled per IP.
- **Scopes:** `POST /v1/seal` needs `seal`; `POST /v1/verify` needs `verify`; `GET /v1/records/:id` and `GET /v1/verifications/:id` need `read`; `POST /v1/subjects/:id/delete` needs `delete`. A missing scope returns `403 FORBIDDEN`.

### POST /v1/seal

Request body: `proofFamily`, `privacyMode`, `proofSystemId`, `domain`, `publicInputs`, optional `disclosures`, optional `subjectId`, optional `retentionDays` (default 30, maximum 365).

- **201** — the canonical envelope, a persisted record reference (`record.recordId`), `zkClaim: "NONE"` and `proofBackend: "NOT_BUILT"`.
- **400** — a refusal with its code: `ENVELOPE_INVALID`, `PUBLIC_INPUTS_LEAK`, `FAMILY_UNKNOWN`, `PRIVACY_MODE_UNKNOWN`, `PROOF_SYSTEM_UNKNOWN`, `DOMAIN_INVALID`, `RETENTION_INVALID`, `SUBJECT_INVALID`.

A refusal is never a 500. A sealing error is a client error with a name.

### POST /v1/verify

Request body: `envelope`, optional `expectation`.

- **200** — always, when the request is well-formed. The body carries `verificationId`, `bindingVerdict` (`VERIFIED` / `INVALID`), `verdict` (`NOT_PROVEN` / `INVALID`), `code` (a named refusal or `PROOF_BACKEND_ABSENT` for a bound envelope with no backend), `l4Verdict` (`INCONCLUSIVE`), `zkClaim`, and the per-check booleans. The verification result is persisted with the same retention default.
- **400** — the request carried no envelope, or was not JSON.

**A verification failure is not an HTTP failure.** The gate's verdict is data; conflating the two is how integrators end up treating a 200 as approval. There is no `proofValid` field on the wire, for the same reason there is none in the module.

### Persistence endpoints

- `GET /v1/records/:id` (`read`) — returns a sealed envelope record, including its envelope, while it is within retention and not tombstoned. Expired or deleted records return `404 NOT_FOUND`.
- `GET /v1/verifications/:id` (`read`) — returns a persisted verification result while it is within retention. Expired results return `404 NOT_FOUND`.
- `POST /v1/subjects/:id/delete` (`delete`) — tombstones every sealed-envelope record for that subject and clears its stored envelope bytes. Returns `deletedCount`. Backups and external log pipelines need their own deletion process.

Persistence stores API keys (hashes only), sealed envelopes, verification results, rate windows and auth-failure counters in SQLite (`node:sqlite`). Storage does not turn a binding into a proof.

## Codes and status, together

| Situation | HTTP | `verdict` | `code` |
|---|---|---|---|
| Bound, no backend | 200 | `NOT_PROVEN` | `PROOF_BACKEND_ABSENT` |
| Another chain's envelope | 200 | `INVALID` | `DOMAIN_MISMATCH` |
| Another receipt | 200 | `INVALID` | `COMMITMENT_MISMATCH` |
| Another policy hash | 200 | `INVALID` | `POLICY_MISMATCH` |
| Circuit version drift | 200 | `INVALID` | `CIRCUIT_VERSION_MISMATCH` |
| Edited envelope | 200 | `INVALID` | `ENVELOPE_INVALID` |
| Unregistered system | 200 | `INVALID` | `PROOF_SYSTEM_UNKNOWN` |
| Witness in public inputs at seal | 400 | — | `PUBLIC_INPUTS_LEAK` |
| Missing envelope | 400 | — | `ENVELOPE_INVALID` |
| Missing, invalid, revoked or expired key | 401 | — | `UNAUTHORIZED` |
| Key lacks the route scope | 403 | — | `FORBIDDEN` |
| Rate limit or auth-failure throttle exceeded | 429 | — | `RATE_LIMITED` |
| Request body over 64 KiB | 413 | — | `REQUEST_TOO_LARGE` |
| Unknown route | 404 | — | `NOT_FOUND` |

Every error response still carries `zkClaim: "NONE"`, `proofBackend: "NOT_BUILT"` and `l4Claimable: false`.

## What this surface will not become

- It will not accept a proof and return `valid: true`. There is no proof backend on this surface, and it has no field for that answer.
- It will not turn a persisted envelope into an audit proof or a safety claim. Storage has retention and subject deletion; it is not a legal retention policy.
- It will not sign an envelope or claim authorship. API keys authenticate callers only.
- It will not claim L4 or upgrade `zkClaim` while no independent review exists. `reviewStatus: "ABSENT"` is returned on health, and every response pins `zkClaim: "NONE"`.

## Limits, stated

No TLS: terminate TLS at a reverse proxy, and bind to loopback when no proxy is used. `tenantId` is a storage partition label, not a multi-tenant authentication boundary. Keys are host-level API credentials, not user identity, RBAC or SSO. The surface exposes no PSL policy circuit prover or verifier; that circuit remains separate, scoped to `PRIVATE_SPENDING_LIMITS`, and self-reviewed only. Independent review is still missing (`GAP-REVIEW`).
