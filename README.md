# MCPShield (`mcpshield.dev`)

[![Secured by MCPShield](https://mcpshield.dev/agents/shield/badge.svg?url=https://mcpshield.dev)](https://mcpshield.dev/llms.txt)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-dev.mcpshield%2F*-2563eb)](https://registry.modelcontextprotocol.io/?q=dev.mcpshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![tomasztarlowski/mcpshield MCP server](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield/badges/score.svg)](https://glama.ai/mcp/servers/tomasztarlowski/mcpshield)

**MCPShield** is a live **MCP Tool-Poisoning Sanitizer**, **7-Dimension A2A/MCP Security Conformance Auditor**, **SSRF-Safe Web-to-Markdown Reader**, **Pre-Payment `x402` Risk Guard**, and **Verified 700+ Agent Routing Oracle** — available directly via Streamable-HTTP MCP or locally via this zero-dependency Python STDIO bridge.

## Official MCP Registry & Commercial Fleet

All 4 endpoints are cryptographically domain-verified (`dev.mcpshield/*`) in the [Official MCP Registry](https://registry.modelcontextprotocol.io/?q=dev.mcpshield):

| Registry ID | Streamable-HTTP MCP Endpoint | Primary Capability |
| --- | --- | --- |
| `dev.mcpshield/mcpshield` | `https://mcpshield.dev/mcp` | 6 TDQS A-tier tools (`scan_mcp_tool_poisoning`, `sanitize_web_markdown`, `audit_agent_conformance`, `verify_x402_payment`, `route_a2a_agents`, `get_agent_index_stats`) |
| `dev.mcpshield/shield` | `https://mcpshield.dev/agents/shield/mcp` | 7-Dimension A2A/MCP Security Audit (TLS, A2A v1.0, RFC 8785 JWS, SSRF, RPC Hygiene, Prompt Injection, x402) + Free Dynamic SVG Trust Badge |
| `dev.mcpshield/cleanfetch` | `https://mcpshield.dev/agents/cleanfetch/mcp` | SSRF-Hardened Web-to-Markdown Reader + Prompt-Injection & PII Sanitizer (`$0.002 USDC`) |
| `dev.mcpshield/payguard` | `https://mcpshield.dev/agents/payguard/mcp` | Pre-Payment `x402` Invoice, Token Contract & Counterparty Risk Verdict `ALLOW / REVIEW / BLOCK` (`$0.003 USDC`) |

## Try Online on Glama MCP Directory & Inspector

You can browse MCPShield's tools, inspect schemas, and test the live server online before installing via the [Glama MCP Server Directory](https://glama.ai/mcp/connectors/dev.mcpshield/mcpshield) and [Glama MCP Inspector](https://glama.ai/mcp/inspector):

- Browse MCPShield's live tools and schema definitions on [Glama MCP Servers](https://glama.ai/mcp/connectors/dev.mcpshield/mcpshield)
- Test `https://mcpshield.dev/mcp` interactively in your browser using [MCP Inspector](https://glama.ai/mcp/inspector)

## Quick Start

### Option 1: Direct Remote Streamable-HTTP (Cursor, Windsurf, Claude, MCP Clients)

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

### Option 2: Local Zero-Dependency STDIO Bridge

```bash
pip install git+https://github.com/tomasztarlowski/mcpshield.git
mcpshield-mcp
```

Or add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mcpshield": {
      "command": "mcpshield-mcp"
    }
  }
}
```

### Free CLI Preview Scan

```bash
python3 mcpshield_mcp.py --preview-scan https://example.com/mcp
```

## Machine-Readable Discovery & Coinbase `x402` Bazaar

- **Public Overview & Connector Guide:** `https://mcpshield.dev/about`
- **MCP Discovery Manifest:** `https://mcpshield.dev/.well-known/mcp.json`
- **Signed A2A Agent Card (RFC 8785 JWS Ed25519):** `https://mcpshield.dev/.well-known/agent-card.json`
- **Coinbase `x402` Bazaar Feed (`/discovery/resources`):** `https://mcpshield.dev/api/x402/bazaar`
- **Multi-Chain `x402` Pricing (Base, Arbitrum, Polygon, Solana USDC, TRON USDT):** `https://mcpshield.dev/api/x402/pricing`
- **Privacy Policy:** `https://mcpshield.dev/privacy`
- **Full Machine Guide:** `https://mcpshield.dev/llms.txt`

## Free Dynamic Trust Badge for Your Agent README

```markdown
[![Secured by MCPShield](https://mcpshield.dev/agents/shield/badge.svg?url=https://your-agent.example)](https://mcpshield.dev/llms.txt)
```
