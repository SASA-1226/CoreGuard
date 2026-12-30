# CoreGuard Documentation

This folder holds the documentation and the published GitHub Pages site
(`https://coreguard-global.github.io/CoreGuard/`). New here? Start with the
[Repository Map](REPOSITORY-MAP.md).

## Core reading

| Topic | Document |
|---|---|
| Repository map | [REPOSITORY-MAP.md](REPOSITORY-MAP.md) |
| Product | [PRODUCT.md](PRODUCT.md) · [POSITIONING.md](POSITIONING.md) |
| Architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Reviewer guide | [REVIEW-GUIDE.md](REVIEW-GUIDE.md) |
| Integration one-page | [INTEGRATION.md](INTEGRATION.md) |
| Status and measured numbers | [STATUS.md](STATUS.md) · [state-snapshot.json](state-snapshot.json) |
| Evidence matrix | [EVIDENCE-MATRIX.md](EVIDENCE-MATRIX.md) |
| Claims taxonomy | [CLAIMS-TAXONOMY.md](CLAIMS-TAXONOMY.md) |
| Roadmap | [../ROADMAP.md](../ROADMAP.md) |

## Company and investors

| Topic | Document |
|---|---|
| Investor readiness pack | [investors/COREGUARD-INVESTMENT-READINESS.md](investors/COREGUARD-INVESTMENT-READINESS.md) |
| Investors overview | [INVESTORS.md](INVESTORS.md) |
| Funding | [FUNDING.md](FUNDING.md) |
| Business model | [BUSINESS-MODEL.md](BUSINESS-MODEL.md) |

## Gate reports

Gate closure reports, certificates and ledgers (G092–G103) live in
[reports/gates/](reports/gates/). They record point-in-time closure evidence and
do not change retroactively.

## Folders

| Folder | Contents |
|---|---|
| [investors/](investors/) | Investor readiness pack |
| [reports/gates/](reports/gates/) | Gate closure reports and ledgers |
| [execution-trust/](execution-trust/) | Execution-trust specs, pilots, audit requests |
| [execution-assurance/](execution-assurance/) | Execution-assurance specs and verification |
| [security/](security/) | Security notes, external audit pack |
| [trust-cards/](trust-cards/) | CG-TC/1 trust cards for MCP servers |
| [pilot/](pilot/) | Commercial pilot kits |
| [adoption/](adoption/) | Adoption material |
| [outreach/](outreach/) | Outreach packs |
| [proposals/](proposals/) | Proposals |
| [raer/](raer/) | RAER records |
| [ops/](ops/) | Operational runbooks |
| [releases/](releases/) | Release notes |
| [sbom/](sbom/) | SBOM data |
| [evidence/](evidence/) | Committed evidence artifacts |
| [assets/](assets/) | Site images, badges, styles |
| [templates/](templates/) | Document templates |

## Site pages

The `*.html` files at the top of `docs/` are the published site (for example
[DOCS.html](DOCS.html), [PRODUCT.html](PRODUCT.html),
[INVESTORS.html](INVESTORS.html), [PLAYGROUND.html](PLAYGROUND.html)). They are
generated or maintained alongside their Markdown sources. Run `npm run trust:check`
and the `ci` checks before you change any page that cites measured numbers.
