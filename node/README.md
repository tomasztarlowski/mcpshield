# MCPShield CLI & SDK (`mcpshield-dev`)

**Zero-dependency Node.js 18+ CLI, TypeScript SDK, and CI/CD security gate for Model Context Protocol (MCP) servers and Agent-to-Agent (A2A) endpoints.**

Detect hidden tool-poisoning directives, prompt-injection payloads, SSRF exposure, unsigned Agent Cards (RFC 8785 JWS), and post-audit schema rug-pulls before connecting Claude, Cursor, Windsurf, or autonomous AI agents to third-party MCP servers.

- **Live Trust Directory:** [https://mcpshield.dev](https://mcpshield.dev)
- **CLI & GitHub Actions Docs:** [https://mcpshield.dev/cli](https://mcpshield.dev/cli)
- **Live Threat Feed & Rug-Pull Alerts:** [https://mcpshield.dev/threats](https://mcpshield.dev/threats)
- **API Keys (Free 25/day · Pro 5,000/day):** [https://mcpshield.dev/pricing](https://mcpshield.dev/pricing)
- **GitHub Source & CI Action:** [https://github.com/tomasztarlowski/mcpshield](https://github.com/tomasztarlowski/mcpshield)
- **2026 Empirical Security Study (69,759 Servers / 314 Incidents):** [MCP_SECURITY_REPORT_2026.md](https://github.com/tomasztarlowski/mcpshield/blob/main/docs/MCP_SECURITY_REPORT_2026.md)

---

## Quick Start (Zero Install)

`mcpshield-dev` ships with **0 dependencies** and runs on built-in Node.js 18+ `fetch`.

```bash
# Run an instant security scan from npm without installing
npx --yes mcpshield-dev scan "https://mcpshield.dev/mcp" --min-score 80

# Or run directly from the SHA-256-verified release tarball
npx --yes --package=https://mcpshield.dev/downloads/mcpshield-dev-1.4.13.tgz mcpshield-dev scan "https://mcpshield.dev/mcp" --min-score 80

# Or install globally
npm install -g mcpshield-dev
mcpshield scan "https://your-server.example/mcp" --min-score 80
```

---

## Authenticated Deep Scan & SARIF 2.1.0 Export

Create a **Free API key (25 scans/day, no card required)** or **Pro plan ($19/mo, 5,000 scans/day)** at [https://mcpshield.dev/pricing](https://mcpshield.dev/pricing):

```bash
export MCPSHIELD_API_KEY="mcps_..."

# Deep MCP tool-poisoning scan + SARIF 2.1.0 report for GitHub Code Scanning
npx --yes --package=https://mcpshield.dev/downloads/mcpshield-dev-1.4.13.tgz mcpshield-dev scan "https://your-server.example/mcp" \
  --mode mcp-sanitize \
  --min-score 80 \
  --sarif mcpshield.sarif

# Check your current plan and remaining daily quota
npx --yes --package=https://mcpshield.dev/downloads/mcpshield-dev-1.4.13.tgz mcpshield-dev account
```

### Example JSON Output (`--json`)

```json
{
  "ok": true,
  "target_url": "https://mcpshield.dev/mcp",
  "trust_score": 92,
  "grade": "A",
  "verdict": "ALLOW",
  "findings_count": 0,
  "sarif_file": "mcpshield.sarif",
  "receipt": {
    "tier": "pro",
    "remaining_calls_today": 4999,
    "daily_limit": 5000
  }
}
```

---

## Programmatic Node.js / TypeScript SDK

`mcpshield-dev` includes full TypeScript declarations (`index.d.ts`) for gating dynamic MCP server connections inside your agent runtime:

```ts
// npm install https://mcpshield.dev/downloads/mcpshield-dev-1.4.13.tgz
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

---

## CLI Reference

| Option | Default | Description |
| --- | --- | --- |
| `scan <url>` | required | Public `https://` URL of the MCP server or A2A agent to audit |
| `--mode` | `oracle` | `oracle` (trust score + drift/incident history), `mcp-sanitize` (tool-poisoning), or `audit` (7D conformance) |
| `--min-score` | `75` | Minimum passing trust score (`0`–`100`); exits with code `1` if below threshold |
| `--api-key` | `$MCPSHIELD_API_KEY` | MCPShield API key (`mcps_...`) |
| `--sarif <file>` | — | Write a SARIF 2.1.0 report for GitHub Security / Code Scanning |
| `--json` | `false` | Emit machine-readable JSON to stdout |
| `--preview` | `false` | Force free preview mode without consuming daily API quota |
| `--base-url` | `https://mcpshield.dev` | Override API host |

### CI/CD Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | **PASS** — `trust_score >= --min-score` and `verdict !== "BLOCK"` |
| `1` | **FAIL** — Security gate failed (blocks pull request merge) |
| `2` | **ERROR / QUOTA** — Missing/invalid API key (`401`), quota reached (`402`/`429`), or network error |

---

## GitHub Actions CI/CD Security Gate

Save as `.github/workflows/mcpshield.yml` and add `MCPSHIELD_API_KEY` under **Settings → Secrets and variables → Actions**:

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
      - name: Scan MCP server & export SARIF 2.1.0
        env:
          MCPSHIELD_API_KEY: ${{ secrets.MCPSHIELD_API_KEY }}
        run: |
          npx --yes --package=https://mcpshield.dev/downloads/mcpshield-dev-1.4.13.tgz mcpshield-dev scan "https://your-server.example/mcp" \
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

## Security & License

- **Zero dependencies:** uses only Node.js built-in `fetch`, `node:fs`, and `node:path`.
- **SSRF-isolated scanning:** probes run remotely on MCPShield's isolated firewall; private, loopback, and cloud metadata IPs are blocked.
- **License:** [MIT](./LICENSE).
