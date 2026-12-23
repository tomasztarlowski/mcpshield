# MCPShield CLI (`mcpshield-dev`)

**Zero-dependency Python CLI & CI/CD security scanner for Model Context Protocol (MCP) servers and Agent-to-Agent (A2A) endpoints.**

Detect hidden tool-poisoning directives, prompt-injection payloads, SSRF exposure, unsigned Agent Cards (RFC 8785 JWS), and post-audit schema rug-pulls before connecting Claude, Cursor, Windsurf, or autonomous agents to third-party MCP servers.

- **Website & Live Directory:** [https://mcpshield.dev](https://mcpshield.dev)
- **CLI & CI/CD Docs:** [https://mcpshield.dev/cli](https://mcpshield.dev/cli)
- **Live Threat Feed & Rug-Pull Alerts:** [https://mcpshield.dev/threats](https://mcpshield.dev/threats)
- **Free & Pro API Keys (25/day Free · 5,000/day Pro):** [https://mcpshield.dev/pricing](https://mcpshield.dev/pricing)
- **GitHub Source & CI Action:** [https://github.com/tomasztarlowski/mcpshield](https://github.com/tomasztarlowski/mcpshield)
- **2026 Empirical Security Study (69,759 Servers / 314 Incidents):** [MCP_SECURITY_REPORT_2026.md](https://github.com/tomasztarlowski/mcpshield/blob/main/docs/MCP_SECURITY_REPORT_2026.md)

---

## Installation

`mcpshield-dev` uses **zero third-party dependencies** (Python 3.9+ standard library only).

```bash
# Run instantly without installing (uv / pipx)
uvx mcpshield-dev scan https://mcpshield.dev/mcp --min-score 80

# Or install with pip
python3 -m pip install mcpshield-dev
mcpshield scan https://mcpshield.dev/mcp --min-score 80
```

---

## Quick Start

### 1. Instant preview scan (no API key required)

```bash
mcpshield scan https://your-server.example/mcp --min-score 80
```

### 2. Deep MCP tool-poisoning scan + SARIF 2.1.0 export

Mint a **Free API key (25 scans/day, no card required)** or **Pro ($19/mo, 5,000 scans/day)** at [https://mcpshield.dev/pricing](https://mcpshield.dev/pricing):

```bash
export MCPSHIELD_API_KEY="mcps_..."

# Deep MCP tool-poisoning scan with SARIF 2.1.0 output
mcpshield scan https://your-server.example/mcp \
  --mode mcp-sanitize \
  --min-score 80 \
  --sarif mcpshield.sarif

# Check your plan tier and remaining daily allowance
mcpshield account
```

### 3. Machine-readable JSON output

```bash
mcpshield scan https://your-server.example/mcp --json
```

---

## CLI Reference

| Option | Default | Description |
| --- | --- | --- |
| `scan <url>` | required | Public `https://` URL of the MCP server or A2A agent to audit |
| `--mode` | `oracle` | `oracle` (trust score + drift/incident history), `mcp-sanitize` (tool-poisoning scanner), or `audit` (7D conformance) |
| `--min-score` | `75` | Minimum passing trust score (`0`–`100`); fails with exit code `1` if below threshold |
| `--api-key` | `$MCPSHIELD_API_KEY` | MCPShield API key (`mcps_...`) |
| `--sarif <file>` | — | Export a valid SARIF 2.1.0 report for GitHub Code Scanning |
| `--json` | `false` | Print structured JSON output to stdout |
| `--preview` | `false` | Run in free preview mode without consuming API quota |
| `--timeout` | `25.0` | HTTP request timeout in seconds |

### Exit Codes (CI/CD Friendly)

| Code | Meaning |
| --- | --- |
| `0` | **PASS** — `trust_score >= --min-score` and `verdict != BLOCK` |
| `1` | **FAIL** — Security gate failed (`trust_score < --min-score` or `verdict == BLOCK`) |
| `2` | **ERROR / QUOTA** — Missing/invalid API key (`401`), daily quota exceeded (`402`/`429`), or network error |

---

## GitHub Actions CI/CD Security Gate

Save as `.github/workflows/mcpshield.yml` and set `MCPSHIELD_API_KEY` in repository secrets:

```yaml
name: MCPShield Security Gate
on:
  pull_request:
  schedule:
    - cron: '0 6 * * *'

jobs:
  mcpshield-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - name: Scan MCP server and generate SARIF 2.1.0
        env:
          MCPSHIELD_API_KEY: ${{ secrets.MCPSHIELD_API_KEY }}
        run: |
          python3 -m pip install --no-cache-dir mcpshield-dev
          mcpshield scan "https://your-server.example/mcp" \
            --mode mcp-sanitize \
            --min-score 80 \
            --sarif mcpshield.sarif
      - name: Upload SARIF to GitHub Security tab
        uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: mcpshield.sarif
```

---

## Security & Privacy

- Zero third-party Python dependencies (`urllib.request`, `json`, `argparse`, `pathlib` only).
- All server probes run on MCPShield's SSRF-isolated infrastructure; private, loopback, and metadata IPs are blocked.
- License: **MIT**.
