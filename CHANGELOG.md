# Changelog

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
