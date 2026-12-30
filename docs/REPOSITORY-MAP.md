# CoreGuard — Repository Map

Find anything in the tree in under a minute. This page is the map for new
contributors, reviewers and partners. Read it once, then use the linked entry
points.

CoreGuard is one product: **Agent Execution Security** — an authorization
firewall, execution verification, and verifiable consent receipts. Stellar,
Core DAO and Pi are integrations, not separate products. Status labels are
honest: `VERIFIED ≠ SAFE`. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the
ground rules before you open a pull request.

## Start here

| If you want to… | Open |
|---|---|
| Understand the product | [README.md](../README.md) · [docs/PRODUCT.md](PRODUCT.md) · [docs/POSITIONING.md](POSITIONING.md) |
| Understand the architecture | [docs/ARCHITECTURE.md](ARCHITECTURE.md) |
| Run the first demo | [README.md](../README.md) — `npm install` then the first command in "In 30 seconds" |
| Verify the repository locally | [docs/REVIEW-GUIDE.md](REVIEW-GUIDE.md) |
| Integrate a wallet, DEX, payment rail or app | [docs/INTEGRATION.md](INTEGRATION.md) |
| Review the evidence model | [docs/EVIDENCE-MATRIX.md](EVIDENCE-MATRIX.md) · [docs/CLAIMS-TAXONOMY.md](CLAIMS-TAXONOMY.md) |
| Check the current measured status | [docs/STATUS.md](STATUS.md) · [docs/state-snapshot.json](state-snapshot.json) |
| Talk to investors or funders | [docs/investors/COREGUARD-INVESTMENT-READINESS.md](investors/COREGUARD-INVESTMENT-READINESS.md) · [docs/INVESTORS.md](INVESTORS.md) |
| Follow the plan | [ROADMAP.md](../ROADMAP.md) |
| Report a security issue | [SECURITY.md](../SECURITY.md) — never open a public issue |

## Root directory — kept small on purpose

The repository root holds only community files, package manifests and the
landing page. Everything else lives in a folder.

| Path | What it is |
|---|---|
| `README.md` | Product front door and the full catalog of shipped surfaces |
| `CONTRIBUTING.md` | Ground rules, local setup, bounty program, review rules |
| `SECURITY.md` | Vulnerability reporting process |
| `ROADMAP.md` | Milestones and direction |
| `CHANGELOG.md` | Release history |
| `AGENTS.md` | Operational lessons for automated and human contributors |
| `LICENSE`, `LICENSE.md` | License text and the bilingual licensing overview |
| `package.json`, `package-lock.json` | Node workspace root and scripts (the entry point for every command) |
| `foundry.toml` | Foundry configuration for the Solidity contracts |
| `index.html` | Static landing page served at the repository root |
| `.github/` | Workflows, issue templates, composite actions, code owners |
| `.githooks/` | Optional local git hooks (enable with `git config core.hooksPath .githooks`) |

## Top-level folders

| Folder | Purpose | Best entry point |
|---|---|---|
| `packages/` | The engine and every shipped package (workspaces): `cli`, `verifier`, `sdk`, `agent-commerce`, `agent-gate`, `stellar`, `coredao-killer`, `pi-network`, `x402`, `firewall`, `evidence`, `execution-trust`, and more | `packages/cli/` · `packages/cli/src/index.js` |
| `spec/` | Protocol specifications (CGEP/1 and related profiles) | `spec/` |
| `contracts/` | Solidity evidence-registry contracts | `contracts/` |
| `soroban/` | Soroban (Stellar) anchor contracts | `soroban/` |
| `script/` | Foundry deployment scripts (Foundry default folder) | `script/Deploy.s.sol` |
| `scripts/` | Repository tooling: test runner, audits, generators, CI helpers | `scripts/run-tests.mjs` |
| `test/` | The full test suite, grouped by domain (`ci`, `delivery`, `integrations`, `verifier-c`, `firewall`, `zk`, `regression`, `fixtures`, …) | `test/` |
| `examples/` | Runnable examples, demos and integration kits (one folder per surface) | `examples/` |
| `benchmarks/` | Deterministic adversarial corpus, mutation and performance benchmarks | `benchmarks/` |
| `detectors/` | Risk detector suites by domain (`chain`, `lending`, `oracle`, `rwa`, …) | `detectors/` |
| `conformance/` | Conformance vectors and runners | `conformance/` |
| `interop/` | Reciprocal interoperability packages | `interop/aer1-reciprocal/` |
| `fixtures/` | Shared read-only fixture data | `fixtures/` |
| `formal/` | Formal models and proofs | `formal/` |
| `implementations/` | Reference verifiers in other languages | `implementations/python/` |
| `skills/` | Agent skill definitions | `skills/README.md` |
| `detectors/`, `research/`, `reviews/`, `submission/` | Domain detectors, research notes, grant/diligence submissions, review packets | each folder's `README.md` |
| `docs/` | All documentation and the GitHub Pages site (see below) | [docs/README.md](README.md) |
| `docs/reports/gates/` | Gate closure ledgers and reports (G092–G103) | `docs/reports/gates/` |
| `docs/investors/` | Investor readiness pack | [COREGUARD-INVESTMENT-READINESS.md](investors/COREGUARD-INVESTMENT-READINESS.md) |
| `brand/` | Logos, banners, social cover | `brand/` |
| `assets/` | Icons, exported images, generated social images | `assets/README.md` |
| `deploy/` | Kubernetes manifests and reverse-proxy config | `deploy/` |
| `ops/` | Production runbooks (`ops/production/`) and recorded Stellar mainnet facts (`ops/stellar/`) | `ops/` |
| `evidence/` | Committed evidence artifacts and handover records | `evidence/` |
| `templates/` | Scaffolding templates used by the generator | `templates/` |
| `commercial/`, `artifacts/`, `submission/` | Commercial packs, generated artifacts and submission bundles | each folder |
| `CORE-SHIELD-002-Pilot/` | Committed synthetic comparative pilot package (hash-pinned) | `CORE-SHIELD-002-Pilot/README.md` |

### Do not edit these trees by hand

| Tree | Why |
|---|---|
| `coreguard-assurance/` | Byte-frozen assurance records — hashes are verified |
| `coreguard-assurance-v4.2.2-remediation/` | Byte-frozen remediation records |
| `legacy-quarantine/` | Byte-identical archive of retired scripts (manifest-paired) |

These trees are marked `-text` in `.gitattributes` so byte hashes survive
checkout. Change them only through their own freeze and re-pin process; see
`AGENTS.md`.

## Where do I put a new file?

| You are adding… | Put it in |
|---|---|
| A protocol change | `spec/` and the matching `docs/` page in the same change |
| A new engine capability | the owning `packages/<name>/` plus tests in `test/<domain>/` |
| A runnable example | a new folder under `examples/<name>/` with its own `README.md` |
| Repository tooling | `scripts/` (no secrets, no network in verifiers) |
| Documentation | `docs/` — or `docs/reports/gates/` for gate closure ledgers |
| Investor or funding material | `docs/investors/` |
| Brand artwork | `brand/` (source SVG) and `assets/` (exports) |
| A test fixture | `test/fixtures/<name>/` |
| Deployment or operational facts | `deploy/` or `ops/` |
| Temporary output | `var/` (git-ignored) — never commit it |

## `docs/` layout

`docs/` is both the documentation tree and the published GitHub Pages site.
Site pages (`*.html`) and their Markdown sources sit at the top of `docs/` so
their URLs stay flat and stable. Themed sub-folders group the rest:

| Folder | Contents |
|---|---|
| `docs/investors/` | Investor readiness pack |
| `docs/reports/gates/` | Gate closure reports and ledgers (G092–G103) |
| `docs/execution-trust/`, `docs/execution-assurance/` | Execution-trust specs and audit-request packs |
| `docs/security/`, `docs/trust-cards/` | Security notes and CG-TC/1 trust cards |
| `docs/pilot/`, `docs/adoption/`, `docs/outreach/` | Pilot kits, adoption material, outreach packs |
| `docs/proposals/`, `docs/raer/` | Proposals and RAER records |
| `docs/ops/`, `docs/releases/`, `docs/sbom/` | Runbooks, release notes, SBOM data |
| `docs/evidence/` | Committed evidence artifacts referenced by docs |
| `docs/assets/` | Site images, badges, styles |
| `docs/templates/` | Document templates (excluded from the docs command contract) |

Start from [docs/README.md](README.md) for the full documentation index.

## Local checks that matter

Every documented `node`/`npm` command in Markdown runs in CI, and every number
on the trust pages is generated from `docs/state-snapshot.json`. The short
list:

| Command | Checks |
|---|---|
| `npm test` | Full suite, pinned against `docs/state-snapshot.json` |
| `npm run boundary:audit` | Claim and boundary hygiene (expect 0 violations) |
| `npm run claims:audit` | Claims registry consistency |
| `npm run trust:check` | Generated trust pages match the snapshot |
| `npm run ci:map:check` | Generated CI map matches the workflows |
| `node --test test/ci/docs-node-contract.test.js` | Every documented command runs |
| `node --test test/delivery/doc-curl-contract.test.js` | Every documented wire call matches the live endpoint |

CI runs these on Node 22 and 24. Python 3.14 is required only for the
`test/verifier-c/` files; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Conventions that keep the tree healthy

1. **One concern per folder.** New work goes into the owning folder, not the
   root.
2. **Evidence over narrative.** If a change moves a measured number, update
   `docs/state-snapshot.json` and every derived artifact in the same change.
3. **Command contracts.** A new `node`/`npm` line in any Markdown file must be
   classified in the docs-node contract (run it or list a named skip reason).
4. **Hashes are sacred.** Never touch frozen trees by hand.
5. **Links are checked.** When you move or rename a file, update every link in
   the same commit.
