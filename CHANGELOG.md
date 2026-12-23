# Changelog

## v1.4.3 (2026-12-23)
- **Official PyPI & npm Zero-Dependency CLI (`mcpshield-dev@1.4.3`) + TypeScript SDK:** Published zero-dependency Python 3.9+ CLI (`uvx mcpshield-dev` / `pip install mcpshield-dev`) and Node.js 18+ CLI & TypeScript/ESM SDK (`npx --yes mcpshield-dev`, full `node/index.d.ts` declarations) in `python/` and `node/`.
- **2026 Empirical MCP & A2A Security Study (`docs/MCP_SECURITY_REPORT_2026.md`):** Responsibly disclosed analysis across **69,759** active public endpoints (`64,760` MCP servers + `4,999` A2A agents), **5,741** SHA-256 Canary baselines (`97.4%` unsigned), and **314** recorded drift/poisoning incidents (`227` live `DRIFT_DETECTED` mutations, `1` Ed25519 key rotation, `10` live MCP servers embedding literal `"do NOT tell the user"` instructions).
- **Continuous Drift Monitoring & Threat Feed:** Added free daily drift monitoring (`/monitoring`), live threat & drift feed (`/threats`), free API keys (`25 scans/day + 1 monitored server`), and ready-to-copy SARIF 2.1.0 workflow (`examples/mcpshield-security-gate.yml`).

## v1.1.0 (2026-12-16)
- **Official GitHub Action (`uses: tomasztarlowski/mcpshield@v1`):** Zero-dependency CI Security Gate with `--ci-gate`, `--mode {mcp-sanitize,audit,tdqs,full-cert}`, `--min-score`, native **SARIF 2.1.0** export (`--sarif-out`), and automatic GitHub Job Summary + SVG Trust Badges.
- **9 Official MCP Registry Servers (`dev.mcpshield/*`):** Added **`dev.mcpshield/schema-bridge`** (A2A <-> MCP Translator, `$0.002`), **`dev.mcpshield/tdqs-optimizer`** (TDQS Grade-A Auto-Fixer + SVG Badge, `$0.006`), and **`dev.mcpshield/egress-firewall`** (Outbound Secret & PII DLP Judge, `$0.005`).
- **5-in-1 Full Certification Bundle (`/api/x402/full-certification`, `$0.025 USDC`):** Runs 7D Audit + MCP Sanitizer + TDQS Optimizer + RFC 8785 JWS Notary + Canary Drift concurrently (`$0.033` standalone value) with RFC 8785 Master SHA-256.
- **SEO Live Trust Directory (`https://mcpshield.dev/directory`) & 500+ Individual Agent Security Profiles (`/directory/agent/{slug}`)** with Schema.org JSON-LD and 4 dynamic SVG badges per agent.

## v1.0.3 (2026-12-16)
- Added 6th Official MCP Registry server: **`dev.mcpshield/canary`** (`Neuralese Canary` — SLA & MCP/A2A Schema-Drift / Rug-Pull Watchdog, `$0.004 USDC`, dynamic `/agents/canary/badge.svg`).
- Added 5th Official MCP Registry server: **`dev.mcpshield/jws-notary`** (`Neuralese JWS Notary` — RFC 8785 JCS Agent Card Notary & Ed25519 Trust Seal, `$0.005 USDC`).
- Upgraded free `?preview=1` endpoints and unpaid MCP previews to return live, SSRF-validated, cached redacted security teasers (`tools_scanned`, `score`, `grade`, `verdict`, `findings_count`).
- Launched interactive live security scanner, 1-click self-serve `x402 v2` checkout terminal (Base/Arbitrum/Polygon/Solana USDC & TRON USDT), and triple dynamic SVG badge studio at `https://mcpshield.dev/about`.
- Added `glama.json` and `SECURITY.md` for directory verification.

## v1.0.2 (2026-12-16)
- Upgraded `/mcp` to 6 TDQS Grade-A tools (`4.6/5.0` on Glama) with strict `outputSchema` and tool annotations.
- Added scoped CORS + `OPTIONS` preflight support for public MCP/A2A/x402 endpoints.
- Published `dev.mcpshield/{mcpshield,shield,cleanfetch,payguard}` to the Official MCP Registry.
