# Security Policy

## Scope & Architecture
MCPShield (`mcpshield.dev`, `dev.mcpshield/*`) operates as a stateless, SSRF-hardened Model Context Protocol (MCP) server and multi-agent A2A security fleet:
- **Zero credential retention:** No user accounts, cookies, bearer tokens, or private prompts are logged or stored.
- **SSRF isolation:** All outbound probes validate DNS resolution and block loopback, RFC 1918 private networks, link-local/cloud metadata (`169.254.169.254`), and NAT64 prefixes with IP-pinned TLS SNI.
- **On-chain x402 v2 verification:** Strict on-chain receipt verification with SQLite anti-replay (`UNIQUE(network_key, tx_ref)`).

## Reporting a Vulnerability
If you discover a security issue in `mcpshield_mcp.py` or `https://mcpshield.dev`, please open a confidential security advisory via [GitHub Security Advisories](https://github.com/tomasztarlowski/mcpshield/security/advisories/new) or file an issue at [github.com/tomasztarlowski/mcpshield/issues](https://github.com/tomasztarlowski/mcpshield/issues).
