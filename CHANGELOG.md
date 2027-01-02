# Changelog

## v1.4.25

* Corrects offline false alerts on standalone API prerequisites and improves multilingual checks for requests for credentials, hidden actions, or changes to instructions.
* Includes the six published regression datasets (500 descriptions), preserving the first-pass misses and false alert separately.
* Aligns the packaged CLI/SDK, local bridge metadata, Guard and example checksum with the versioned public downloads. Hosted-only changes are documented at [release notes](https://mcpshield.dev/changelog).

## v1.4.22

* The CLI and bridge use the official service origin. Use a new report filename in the current directory for workflow exports.
* Tool descriptions and nested titles are reviewed with more context. See the [new examples and measured errors](eval/README.md).
* Scheduled rechecks distinguish missing captures from partial reads and confirmed evidence.

## v1.4.21

* Oracle reports a policy decision and evidence without a numeric trust score. Review the [migration guide](docs/METHOD.md) before updating your checks.
* The Python and Node clients and the Action check the measured endpoint. Complete results for another target cannot approve a job. Use API keys only with the official service.
* The Action accepts an API key, supports the previous URL input, emits one observation for JSON and SARIF and offers opt-in, same-repository PR comments.
* Inspect saved tool definitions and sign local reports with the Python CLI. [MCPShield Guard](agentshield-guard-1.4.21.py) remains a separate distribution.
* Compare the published development set and later review cases in [the benchmark](eval/README.md). Hosted checks include an optional deeper mode and separate monitoring evidence.
* The six-tool bridge includes output schemas and negotiates three protocol revisions.

## v1.4.20

* Read tool and card results separately in the [change history](https://mcpshield.dev/threats). Compare the first reference and the preceding sample. A visit to an address can leave an older finding open when the relevant evidence is missing.
* Credential warnings and requests now have different handling in more English descriptions. The highest-priority matching rule explains a new decision. Previous restrictions and recorded observations are preserved. See [the method and its limits](docs/METHOD.md).
* [AgentShield Guard](agentshield-guard-1.4.20.py) is a separate, optional local session filter. The CLI packages, GitHub Action and stdio bridge carry the same release number. Installing the CLI leaves session routing unchanged.

## v1.4.15

* Replace earlier CLI, SDK and Action builds before using them to approve a job. Some older builds could pass a review, missing score or a quote for a check. Version 1.4.15 requires mode-specific evidence and an explicit affirmative decision. JSON and SARIF now share one request.
* Separate metadata observation time from HTTPS response time. A monitor can record per-field fingerprints and a reference accepted for that key. Public change records distinguish observations from confirmed actions.
* Use the [version 2 alert and leaderboard contract](docs/METHOD.md) and migrate legacy filters explicitly. The leaderboard orders recent checks. The registry server version, release version and negotiated protocol are separate.
* The stdio bridge matches the six main tool descriptions. Send tool requests separately. The HTTP descriptor moved to `/mcp/info`.

## v1.4.14 (hosted service)

Alert review history, scheduling and quarantine. A subsequent correction replaced public severity labels with INFO and REVIEW. See the [archived snapshot](docs/MCP_SECURITY_REPORT_2026.md).

## v1.4.13 (2026-12-23)

Python and Node.js clients, SDK and stdio bridge. Earlier statistics used ambiguous labels. Use the corrected snapshot and current release when evaluating the product.

## v1.1.0 (2026-12-16)
- **Official GitHub Action (`uses: tomasztarlowski/mcpshield@v1`):** Zero-dependency CI Security Gate with `--ci-gate`, `--mode {mcp-sanitize,audit,tdqs,full-cert}`, `--min-score`, native **SARIF 2.1.0** export (`--sarif-out`), and automatic GitHub Job Summary + SVG Trust Badges.
- **9 Official MCP Registry Servers (`dev.mcpshield/*`):** Added **`dev.mcpshield/schema-bridge`** (A2A <-> MCP Translator, `$0.002`), **`dev.mcpshield/tdqs-optimizer`** (TDQS Grade-A Auto-Fixer + SVG Badge, `$0.006`), and **`dev.mcpshield/egress-firewall`** (Outbound Secret & PII DLP Judge, `$0.005`).
- **5-in-1 Full Certification Bundle (`/api/x402/full-certification`, `$0.025 USDC`):** Runs 7D Audit + MCP Sanitizer + TDQS Optimizer + RFC 8785 JWS Notary + Canary Drift concurrently (`$0.033` standalone value) with RFC 8785 Master SHA-256.
- **SEO Live Trust Directory (`https://mcpshield.dev/directory`) & 500+ Individual Agent Security Profiles (`/directory/agent/{slug}`)** with Schema.org JSON-LD and 4 dynamic SVG badges per agent.

## v1.0.3 (2026-12-16)
- Added 6th Official MCP Registry server: **`dev.mcpshield/canary`** (`Neuralese Canary` - SLA & MCP/A2A Schema-Drift / Rug-Pull Watchdog, `$0.004 USDC`, dynamic `/agents/canary/badge.svg`).
- Added 5th Official MCP Registry server: **`dev.mcpshield/jws-notary`** (`Neuralese JWS Notary` - RFC 8785 JCS Agent Card Notary & Ed25519 Trust Seal, `$0.005 USDC`).
- Upgraded free `?preview=1` endpoints and unpaid MCP previews to return live, SSRF-validated, cached redacted security teasers (`tools_scanned`, `score`, `grade`, `verdict`, `findings_count`).
- Launched interactive live security scanner, 1-click self-serve `x402 v2` checkout terminal (Base/Arbitrum/Polygon/Solana USDC & TRON USDT), and triple dynamic SVG badge studio at `https://mcpshield.dev/about`.
- Added `glama.json` and `SECURITY.md` for directory verification.

## v1.0.2 (2026-12-16)
- Upgraded `/mcp` to 6 TDQS Grade-A tools (`4.6/5.0` on Glama) with strict `outputSchema` and tool annotations.
- Added scoped CORS + `OPTIONS` preflight support for public MCP/A2A/x402 endpoints.
- Published `dev.mcpshield/{mcpshield,shield,cleanfetch,payguard}` to the Official MCP Registry.
