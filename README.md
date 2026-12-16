# MCPShield (`mcpshield.dev`)

[![MCPShield 7D Trust Badge](https://mcpshield.dev/agents/shield/badge.svg?url=https://mcpshield.dev)](https://mcpshield.dev/about)
[![MCPShield RFC 8785 Notary Seal](https://mcpshield.dev/agents/jws-notary/seal.svg?url=https://mcpshield.dev)](https://mcpshield.dev/about)
[![MCPShield Canary Drift Watchdog](https://mcpshield.dev/agents/canary/badge.svg?url=https://mcpshield.dev/mcp)](https://mcpshield.dev/about)
[![MCPShield TDQS Grade](https://mcpshield.dev/agents/tdqs-optimizer/badge.svg?url=https://mcpshield.dev/mcp)](https://mcpshield.dev/about)

[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-9%20Verified%20Servers-2563eb)](https://registry.modelcontextprotocol.io/?q=dev.mcpshield)
[![Glama Score](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield/badges/score.svg)](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**MCPShield** is a live, stateless, SSRF-hardened **MCP Tool-Poisoning Sanitizer**, **7-Dimension A2A/MCP Security Conformance Auditor**, **RFC 8785 Ed25519 JWS Notary**, **Canary Rug-Pull & Schema-Drift Watchdog**, **SSRF-Safe Web-to-Markdown Sanitizer**, **Pre-Payment `x402` Risk Guard**, and **Verified 3,900+ Agent Routing Oracle**.

- **Interactive Live Scanner, SVG Badge Studio & Self-Serve `x402 v2` Checkout:** [https://mcpshield.dev/about](https://mcpshield.dev/about)
- **Live Public Trust Directory (3,800+ MCP & A2A Agents + Individual Security Profiles):** [https://mcpshield.dev/directory](https://mcpshield.dev/directory)
- **5-in-1 Full Certification Bundle (`$0.025 USDC`):** `https://mcpshield.dev/api/x402/full-certification?url=https://your-server.example/mcp&preview=1`
- **Glama Verified Connector (`Grade A · 4.6/5.0`):** [Glama MCP Connectors](https://glama.ai/mcp/connectors/dev.mcpshield/mcpshield) · [Glama MCP Servers](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield) · [Glama MCP Inspector](https://glama.ai/mcp/inspector)

## Official MCP Registry & 9-Server Commercial Fleet (`dev.mcpshield/*`)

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

## Quick Start

### Option 1: Direct Remote Streamable-HTTP (Cursor, Windsurf, Claude Code, MCP Clients)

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

### Option 2: Local Zero-Dependency STDIO Bridge (Claude Desktop)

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

### Option 3: Official GitHub Action CI Security Gate (`uses: tomasztarlowski/mcpshield@v1`)

Gate every pull request with live tool-poisoning detection, native **SARIF 2.1.0** code scanning upload, and automatic Job Summaries:

```yaml
- name: MCPShield Security Gate
  uses: tomasztarlowski/mcpshield@v1
  with:
    target-url: https://your-server.example/mcp
    mode: mcp-sanitize # mcp-sanitize | audit | tdqs | full-cert
    min-score: 85
    sarif-file: mcpshield.sarif
```

### Option 4: Programmatic `x402 v2` Paid Unlock (Python)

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

## Free Dynamic SVG Badges for Your Agent README

Embed live, auto-updating security badges directly in your GitHub README (or customize them visually at [mcpshield.dev/about](https://mcpshield.dev/about#badges)):

```markdown
[![MCPShield 7D Trust Badge](https://mcpshield.dev/agents/shield/badge.svg?url=https://your-agent.example)](https://mcpshield.dev/about)
[![MCPShield RFC 8785 Notary Seal](https://mcpshield.dev/agents/jws-notary/seal.svg?url=https://your-agent.example)](https://mcpshield.dev/about)
[![MCPShield Canary Drift Watchdog](https://mcpshield.dev/agents/canary/badge.svg?url=https://your-agent.example/mcp)](https://mcpshield.dev/about)
```

## Machine-Readable Discovery & Coinbase `x402` Bazaar

- **Interactive Scanner & Checkout:** `https://mcpshield.dev/about`
- **MCP Discovery Manifest:** `https://mcpshield.dev/.well-known/mcp.json`
- **Signed A2A Agent Card (RFC 8785 JWS Ed25519):** `https://mcpshield.dev/.well-known/agent-card.json`
- **Coinbase `x402` Bazaar Discovery Feed:** `https://mcpshield.dev/api/x402/bazaar`
- **Multi-Chain `x402` Pricing (Base, Arbitrum, Polygon, Solana USDC, TRON USDT):** `https://mcpshield.dev/api/x402/pricing`
- **Privacy Policy:** `https://mcpshield.dev/privacy`
- **Full Machine Guide:** `https://mcpshield.dev/llms.txt`
