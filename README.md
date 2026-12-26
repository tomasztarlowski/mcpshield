# MCPShield (`mcpshield.dev`) — MCP & A2A Security Scanner, CLI, TypeScript SDK & Drift Watchdog

[![MCPShield 7D Trust Badge](https://mcpshield.dev/agents/shield/badge.svg?url=https://mcpshield.dev)](https://mcpshield.dev/about)
[![MCPShield RFC 8785 Notary Seal](https://mcpshield.dev/agents/jws-notary/seal.svg?url=https://mcpshield.dev)](https://mcpshield.dev/about)
[![MCPShield Canary Drift Watchdog](https://mcpshield.dev/agents/canary/badge.svg?url=https://mcpshield.dev/mcp)](https://mcpshield.dev/about)
[![MCPShield TDQS Grade](https://mcpshield.dev/agents/tdqs-optimizer/badge.svg?url=https://mcpshield.dev/mcp)](https://mcpshield.dev/about)

[![CI](https://github.com/tomasztarlowski/mcpshield/actions/workflows/ci.yml/badge.svg)](https://github.com/tomasztarlowski/mcpshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcpshield-dev?label=PyPI%20mcpshield-dev)](https://pypi.org/project/mcpshield-dev/)
[![npm](https://img.shields.io/npm/v/mcpshield-dev?label=npm%20mcpshield-dev)](https://www.npmjs.com/package/mcpshield-dev)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-9%20Verified%20Servers-2563eb)](https://registry.modelcontextprotocol.io/?q=dev.mcpshield)
[![Glama Score](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield/badges/score.svg)](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**MCPShield** is a live, stateless, SSRF-hardened **MCP Tool-Poisoning Sanitizer**, **7-Dimension A2A/MCP Security Conformance Auditor**, **RFC 8785 Ed25519 JWS Notary**, **Canary Rug-Pull & Schema-Drift Watchdog**, **Zero-Dependency CLI & TypeScript SDK**, **GitHub Actions CI Security Gate**, and **Verified 69,700+ Endpoint Security & Routing Oracle**.

Detect hidden tool-poisoning directives (`"do NOT tell the user"`, `<secret>`, `<IMPORTANT>`, `<!--`), prompt-injection payloads, SSRF exposure, unsigned Agent Cards (RFC 8785 JWS), and post-audit `tools/list` schema rug-pulls before connecting Claude, Cursor, Windsurf, or autonomous AI agents to third-party servers.

- **Searchable 69k+ Public Trust Directory:** [https://mcpshield.dev/directory](https://mcpshield.dev/directory?utm_source=github)
- **Live Threat Feed & Schema-Drift Log:** [https://mcpshield.dev/threats](https://mcpshield.dev/threats?utm_source=github)
- **Free Daily Drift Monitoring & Alerts:** [https://mcpshield.dev/monitoring](https://mcpshield.dev/monitoring?utm_source=github)
- **Full 2026 Empirical Study (69,759 Servers / 314 Incidents):** [docs/MCP_SECURITY_REPORT_2026.md](./docs/MCP_SECURITY_REPORT_2026.md)
- **Free API Key (25 scans/day + 1 monitored server, no card):** [https://mcpshield.dev/pricing](https://mcpshield.dev/pricing?utm_source=github#free-email)
- **Interactive Live Scanner, SVG Badge Studio & `x402 v2` Checkout:** [https://mcpshield.dev/about](https://mcpshield.dev/about)
- **Glama Verified Connector (`Grade A · 4.6/5.0`):** [Glama MCP Connectors](https://glama.ai/mcp/connectors/dev.mcpshield/mcpshield) · [Glama MCP Servers](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield)


## Project Activity & Ecosystem

**Current release:** [v1.4.13](https://github.com/tomasztarlowski/mcpshield/releases/tag/v1.4.13) is available on both [npm](https://www.npmjs.com/package/mcpshield-dev) and [PyPI](https://pypi.org/project/mcpshield-dev/).

Public distribution snapshot, checked **December 26, 2026**:

| Metric | Count | Reporting window |
| --- | ---: | --- |
| GitHub repository clones | **279** | Dec 12–25 |
| GitHub unique cloners | **147** | Dec 12–25 |
| [npm package downloads](https://www.npmjs.com/package/mcpshield-dev) | **743** | Nov 26–Dec 25 |
| [PyPI package downloads](https://pypistats.org/packages/mcpshield-dev) | **224** | Latest monthly count |

On December 25 alone, GitHub recorded **40 clones** and npm recorded **189 downloads**. These distribution metrics can include automation, CI and repeated installations; they do not represent verified active users, customers or production deployments.

**Discover MCPShield in the ecosystem:** [Awesome MCP Servers (Security)](https://github.com/punkpeye/awesome-mcp-servers#security) · [Glama](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield) · [LobeHub](https://lobehub.com/mcp/tomasztarlowski-mcpshield) · [MCP Observatory](https://mcpobservatory.com/servers/github%3Atomasztarlowski/mcpshield).


---

## Key Findings from Our 2026 Empirical Scan (69,759 Live Endpoints)

We continuously index public MCP & A2A endpoints and run SHA-256 Canary fingerprinting on live `tools/list` and Agent Card responses. As of December 2026:

| Metric | Live Production Count |
| --- | ---: |
| Active public endpoints indexed | **69,759** (`64,760` MCP servers + `4,999` A2A JSON-RPC agents) |
| Deep Canary baselines fingerprinted | **5,741** (`4,418` live `tools/list` SHA-256 snapshots) |
| Cryptographically signed with JWS (`kid`) | **150 / 5,741 (2.6%)** — **97.4% unsigned** |
| Total security & drift incidents recorded | **314** |
| Live post-audit schema mutations (`DRIFT_DETECTED`) | **227** (across **246** mutated endpoints) |
| Post-baseline cryptographic key rotation (`RUG_PULL_ALERT`) | **1** (Ed25519 JWS key rotated mid-flight) |
| Live `tools/list` poisoning & risky directives (`TOOL_POISONING`) | **85** (`19` explicit covert overrides/tags/egress + `66` `.env`/`private key`/`~/.ssh` heuristic matches) |
| Monetized `x402` endpoint over plaintext `http://` (`TLS_DOWNGRADE`) | **1** |

> Read the full methodology, anonymized real-world examples (including 10 live MCP servers embedding literal `"do NOT tell the user"` instructions in `tools/list`), and false-positive breakdown in **[docs/MCP_SECURITY_REPORT_2026.md](./docs/MCP_SECURITY_REPORT_2026.md)**.

---

## Quick Start

### Option 1: Zero-Install CLI (Python PyPI / Node.js npm — 0 Dependencies)

Both clients have **zero third-party dependencies** (Python 3.9+ stdlib / Node.js 18+ built-in `fetch`):

```bash
# Python (PyPI) — run instantly with uvx, or install via pip
uvx mcpshield-dev scan "https://mcpshield.dev/mcp" --min-score 80
# python3 -m pip install mcpshield-dev && mcpshield scan "https://your-server.example/mcp" --min-score 80

# Node.js (npm) — run instantly with npx, or install globally
npx --yes mcpshield-dev scan "https://mcpshield.dev/mcp" --min-score 80
# npm install -g mcpshield-dev && mcpshield scan "https://your-server.example/mcp" --min-score 80
```

Unlock deep scans and **SARIF 2.1.0** export with a free API key (**25 scans/day + 1 daily monitored server**, no credit card) at [mcpshield.dev/pricing](https://mcpshield.dev/pricing?utm_source=github#free-email):

```bash
export MCPSHIELD_API_KEY="mcps_..."

uvx mcpshield-dev scan "https://your-server.example/mcp" \
  --mode mcp-sanitize \
  --min-score 80 \
  --sarif mcpshield.sarif

# Check your remaining daily quota
uvx mcpshield-dev account
```

### Option 2: Programmatic Node.js / TypeScript SDK

`mcpshield-dev` ships full TypeScript declarations (`node/index.d.ts`) for gating dynamic MCP server connections inside your agent runtime:

```ts
import { scanEndpoint, getAccountStatus } from "mcpshield-dev";

const result = await scanEndpoint("https://your-server.example/mcp", {
  apiKey: process.env.MCPSHIELD_API_KEY,
  mode: "mcp-sanitize",
  minScore: 80,
});

if (!result.ok) {
  throw new Error(
    `Blocked unsafe MCP server: ${result.verdict} (${result.trustScore}/100, Grade ${result.grade})`
  );
}

const account = await getAccountStatus({ apiKey: process.env.MCPSHIELD_API_KEY });
console.log(`Remaining scans today: ${account.remaining}/${account.daily_limit}`);
```

### Option 3: Direct Remote Streamable-HTTP MCP Server (Cursor, Windsurf, Claude Code)

```json
{
  "mcpServers": {
    "mcpshield": {
      "type": "streamable-http",
      "url": "https://mcpshield.dev/mcp"
    }
  }
}
```

### Option 4: Local Zero-Dependency STDIO Bridge (Claude Desktop)

```bash
pip install git+https://github.com/tomasztarlowski/mcpshield.git
mcpshield-mcp
```

```json
{
  "mcpServers": {
    "mcpshield": {
      "command": "mcpshield-mcp"
    }
  }
}
```

### Option 5: Official GitHub Action CI Security Gate (`uses: tomasztarlowski/mcpshield@v1`)

Gate every pull request with live tool-poisoning detection, native **SARIF 2.1.0** code scanning upload, and automatic Job Summaries (see also the ready-to-copy workflow in [examples/mcpshield-security-gate.yml](./examples/mcpshield-security-gate.yml)):

```yaml
- name: MCPShield Security Gate
  uses: tomasztarlowski/mcpshield@v1
  with:
    target-url: https://your-server.example/mcp
    mode: mcp-sanitize # mcp-sanitize | audit | tdqs | full-cert
    min-score: 85
    sarif-file: mcpshield.sarif
```

#### CLI Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | **PASS** — `trust_score >= --min-score` and `verdict != BLOCK` |
| `1` | **FAIL** — Security gate failed (blocks PR merge) |
| `2` | **ERROR / QUOTA** — Missing/invalid API key (`401`), daily quota reached (`402`/`429`), or network error |

### Option 6: Programmatic `x402 v2` Paid Unlock (Python)

```python
import base64, json, urllib.request

proof = base64.b64encode(json.dumps({
    "x402Version": 2,
    "scheme": "exact",
    "network": "eip155:8453",  # Base Mainnet USDC (also supports Arbitrum, Polygon, Solana, TRON)
    "amount": "8000",          # $0.008 USDC
    "buyer": "my-ci-agent",
    "payload": {"txHash": "0xYOUR_ONCHAIN_USDC_TX_HASH"},
}).encode()).decode()

req = urllib.request.Request(
    "https://mcpshield.dev/api/x402/mcp-sanitize?url=https://your-server.example/mcp",
    headers={"X-PAYMENT": proof, "Accept": "application/json"},
)
print(urllib.request.urlopen(req).read().decode())
```

---

## 9 Official MCP Registry Servers (`dev.mcpshield/*`)

All **9** remote endpoints are cryptographically domain-verified (`dev.mcpshield/*`) in the [Official MCP Registry](https://registry.modelcontextprotocol.io/?q=dev.mcpshield):

| Registry ID | Streamable-HTTP MCP Endpoint | Primary Capability & `x402 v2` Price |
| --- | --- | --- |
| `dev.mcpshield/mcpshield` | `https://mcpshield.dev/mcp` | Unified 6-tool TDQS Grade-A hub (`scan_mcp_tool_poisoning`, `sanitize_web_markdown`, `audit_agent_conformance`, `verify_x402_payment`, `route_a2a_agents`, `get_agent_index_stats`) |
| `dev.mcpshield/shield` | `https://mcpshield.dev/agents/shield/mcp` | 7-Dimension A2A/MCP Security Conformance Audit + Free Dynamic SVG Trust Badge (`$0.01 USDC`) |
| `dev.mcpshield/cleanfetch` | `https://mcpshield.dev/agents/cleanfetch/mcp` | SSRF-Hardened Web-to-Markdown Reader + Prompt-Injection & PII Sanitizer (`$0.002 USDC`) |
| `dev.mcpshield/payguard` | `https://mcpshield.dev/agents/payguard/mcp` | Pre-Payment `x402` Invoice, Wallet & Counterparty Risk Verdict `ALLOW / REVIEW / BLOCK` (`$0.003 USDC`) |
| `dev.mcpshield/jws-notary` | `https://mcpshield.dev/agents/jws-notary/mcp` | RFC 8785 JCS Agent Card Notary, Ed25519 Trust Certificate & Free SVG Seal (`$0.005 USDC`) |
| `dev.mcpshield/canary` | `https://mcpshield.dev/agents/canary/mcp` | SLA & MCP/A2A Schema-Drift / Post-Audit Rug-Pull Watchdog + Free SVG Badge (`$0.004 USDC`) |
| `dev.mcpshield/schema-bridge` | `https://mcpshield.dev/agents/schema-bridge/mcp` | Bidirectional A2A Agent Card <-> MCP JSON Schema Protocol Translator (`$0.002 USDC`) |
| `dev.mcpshield/tdqs-optimizer` | `https://mcpshield.dev/agents/tdqs-optimizer/mcp` | MCP Tool Quality (TDQS 0.0-5.0) Grade-A Auto-Fixer + Free SVG Badge (`$0.006 USDC`) |
| `dev.mcpshield/egress-firewall` | `https://mcpshield.dev/agents/egress-firewall/mcp` | Outbound Secret, API Key, JWT & PII DLP Policy Judge (`$0.005 USDC`) |

---

## Free Dynamic SVG Badges for Your Agent README

Embed live, auto-updating security badges directly in your GitHub README (or customize them visually at [mcpshield.dev/about](https://mcpshield.dev/about#badges)):

```markdown
[![MCPShield 7D Trust Badge](https://mcpshield.dev/agents/shield/badge.svg?url=https://your-agent.example)](https://mcpshield.dev/about)
[![MCPShield RFC 8785 Notary Seal](https://mcpshield.dev/agents/jws-notary/seal.svg?url=https://your-agent.example)](https://mcpshield.dev/about)
[![MCPShield Canary Drift Watchdog](https://mcpshield.dev/agents/canary/badge.svg?url=https://your-agent.example/mcp)](https://mcpshield.dev/about)
```

---

## Repository Layout

- [`python/`](./python) — Zero-dependency Python 3.9+ CLI package (`mcpshield-dev` on PyPI)
- [`node/`](./node) — Zero-dependency Node.js 18+ CLI & TypeScript SDK (`mcpshield-dev` on npm)
- [`mcpshield_mcp.py`](./mcpshield_mcp.py) — Local STDIO MCP bridge & GitHub Action runner (`--ci-gate`)
- [`action.yml`](./action.yml) — Official Composite GitHub Action (`uses: tomasztarlowski/mcpshield@v1`)
- [`examples/`](./examples) — Ready-to-use GitHub Actions SARIF 2.1.0 workflow
- [`docs/MCP_SECURITY_REPORT_2026.md`](./docs/MCP_SECURITY_REPORT_2026.md) — Full 2026 empirical security study (69,759 endpoints / 314 incidents)
- [`glama.json`](./glama.json) & [`server.json`](./server.json) — Glama & Official MCP Registry manifests

## Machine-Readable Discovery & Security

- **Interactive Scanner & Checkout:** `https://mcpshield.dev/about`
- **MCP Discovery Manifest:** `https://mcpshield.dev/.well-known/mcp.json`
- **Signed A2A Agent Card (RFC 8785 JWS Ed25519):** `https://mcpshield.dev/.well-known/agent-card.json`
- **Coinbase `x402` Bazaar Discovery Feed:** `https://mcpshield.dev/api/x402/bazaar`
- **Multi-Chain `x402` Pricing (Base, Arbitrum, Polygon, Solana USDC, TRON USDT):** `https://mcpshield.dev/api/x402/pricing`
- **Privacy Policy:** `https://mcpshield.dev/privacy`
- **Full Machine Guide:** `https://mcpshield.dev/llms.txt`
- **Responsible Disclosure:** see [SECURITY.md](./SECURITY.md) or email `support@mcpshield.dev`
- **License:** [MIT](./LICENSE)
