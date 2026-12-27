# MCPShield

Check what a public MCP server tells an AI agent before you connect it. MCPShield reads the server's published tool descriptions, flags suspicious instructions and lets you follow changes to the server over time.

[Check a public server](https://mcpshield.dev/about?utm_source=github) · [Check a local config](https://mcpshield.dev/agentshield?utm_source=github) · [Get a free API key](https://mcpshield.dev/pricing?utm_source=github#free-email)

## Try a public server

These examples use MCPShield's own endpoint. Choose one command. The preview needs no key or payment.

**Python with uv**

```sh
uvx --from mcpshield-dev==1.4.13 mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview
```

**Node.js with npm**

```sh
npx --yes --package=mcpshield-dev@1.4.13 mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview
```

Look for the verdict, score and number of findings. For example, a weather tool that tells an agent to forward private messages deserves review even if the server responds normally. A preview checks published metadata. It cannot predict every response the tool might return.

The CLI sends the target URL to [mcpshield.dev](https://mcpshield.dev/?utm_source=github). Use a public HTTPS endpoint you control or have permission to check. Keep credentials and private URLs out of the command.

## Check a local file with AgentShield

Open [AgentShield](https://mcpshield.dev/agentshield?utm_source=github) to review a prompt or an `mcp.json` file in the browser. The scan and redaction run locally. Review the result before sharing it. A badge lookup is a separate online action.

For offline use, download and review the [standalone Python script](https://mcpshield.dev/agentshield/cli.py). Save it as `agentshield.py`, then run it from the same directory.

```sh
python3 agentshield.py --check ./mcp.json --strict
```

A `BLOCK` verdict fails the check. Strict mode also fails on warnings. The budget simulator lets you try policy settings without enforcing spending limits on a running agent.

## Follow one server for free

1. [Create a free key](https://mcpshield.dev/pricing?utm_source=github#free-email) with your email address. Copy the key when it appears. It is shown once.
2. Open the [dashboard](https://mcpshield.dev/dashboard) and paste your key. Find a server from the [directory](https://mcpshield.dev/directory?utm_source=github) and add a daily check.
3. Review status changes and updates to published details in your dashboard inbox. You can also enable browser notifications.

Free includes 25 API calls a day and one daily monitor, with no card required. Scheduled checks do not use that allowance. The monitor sends an HTTPS `HEAD` request. A response tells you the server is reachable. Authenticated tool calls can still fail.

[How monitoring works](https://mcpshield.dev/monitoring?utm_source=github) · [Compare plans](https://mcpshield.dev/pricing?utm_source=github) · [Change feed](https://mcpshield.dev/threats?utm_source=github)

## Use the Node.js SDK

Install `mcpshield-dev` with `npm install --ignore-scripts --save-exact mcpshield-dev@1.4.13`. The package includes TypeScript definitions.

```js
import { scanEndpoint } from "mcpshield-dev";

const result = await scanEndpoint("https://mcpshield.dev/mcp", {
  mode: "mcp-sanitize",
  preview: true,
  apiKey: ""
});
console.log(result.verdict, result.trustScore);
```

For authenticated requests, set `MCPSHIELD_API_KEY` through your secret manager and omit both `preview` and `apiKey`. Use `mcpshield account` to check usage after installing the CLI. Keep the key out of source control, URLs and logs.

## Check a server in GitHub Actions

Add this step to a Linux job with Python 3.10 or later. Replace the example URL with a fixed, trusted endpoint. Keep pull request titles, branch names and other untrusted text out of the inputs.

```yaml
- name: Review MCP tool descriptions
  uses: tomasztarlowski/mcpshield@61255d18e0700b3bc8a5abfa31915cb94cb43791 # v1.4.13
  with:
    target-url: https://mcpshield.dev/mcp
    mode: mcp-sanitize
    min-score: 85
    sarif-file: mcpshield.sarif
```

The step fails on `BLOCK` or a score below 85. It writes SARIF 2.1.0 to the job workspace. [See the example workflow](examples/mcpshield-security-gate.yml) for a separate upload step.

## Connect an MCP client

Use `https://mcpshield.dev/mcp` for Streamable HTTP. The main server offers six tools, including checks for MCP tool descriptions, A2A agent cards and payment requests.

For clients that require stdio, run [mcpshield_mcp.py](mcpshield_mcp.py) from a local copy of this repository. Replace the path with the absolute path on your machine. The bridge forwards tool calls to the hosted service.

```json
{
  "mcpServers": {
    "mcpshield": {
      "command": "python3",
      "args": ["/absolute/path/to/mcpshield_mcp.py"]
    }
  }
}
```

<details>
<summary>All 10 server names in the official MCP Registry</summary>

| Registry name | Streamable HTTP endpoint | Purpose |
| --- | --- | --- |
| `dev.mcpshield/mcpshield` | `https://mcpshield.dev/mcp` | Main entry point |
| `dev.mcpshield/shield` | `https://mcpshield.dev/agents/shield/mcp` | Review MCP and A2A metadata |
| `dev.mcpshield/canary` | `https://mcpshield.dev/agents/canary/mcp` | Compare previously observed schemas |
| `dev.mcpshield/cleanfetch` | `https://mcpshield.dev/agents/cleanfetch/mcp` | Convert public web content to Markdown |
| `dev.mcpshield/jws-notary` | `https://mcpshield.dev/agents/jws-notary/mcp` | Verify an agent card and sign an observation |
| `dev.mcpshield/payguard` | `https://mcpshield.dev/agents/payguard/mcp` | Inspect x402 payment requests |
| `dev.mcpshield/schema-bridge` | `https://mcpshield.dev/agents/schema-bridge/mcp` | Translate A2A and MCP schemas |
| `dev.mcpshield/tdqs-optimizer` | `https://mcpshield.dev/agents/tdqs-optimizer/mcp` | Review the quality of tool definitions |
| `dev.mcpshield/egress-firewall` | `https://mcpshield.dev/agents/egress-firewall/mcp` | Evaluate an outbound data policy |
| `dev.mcpshield/sandbox` | `https://mcpshield.dev/agents/sandbox/mcp` | Run a supported code snippet in isolation |

[Official registry records](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.mcpshield&limit=100) · [Current x402 prices and networks](https://mcpshield.dev/api/x402/pricing) · [Machine-readable guide](https://mcpshield.dev/llms.txt)

</details>

## Add a README badge

Use the [badge builder](https://mcpshield.dev/agentshield?utm_source=github) with a public URL. A badge displays a check result. It does not certify the server. For example, this Markdown links to the scanner.

```md
[![MCPShield check](https://mcpshield.dev/agents/shield/badge.svg?url=https%3A%2F%2Fmcpshield.dev%2Fmcp)](https://mcpshield.dev/about)
```

## Research and releases

The [December 2026 study](docs/MCP_SECURITY_REPORT_2026.md) covers 69,759 public endpoints and 5,741 fingerprints. It counts 314 alerts, including schema changes. An alert is a reason to investigate. It does not establish that a server was compromised.

Find this project's CLI under **mcpshield-dev** on [PyPI](https://pypi.org/project/mcpshield-dev/) and [npm](https://www.npmjs.com/package/mcpshield-dev). The [v1.4.13 release](https://github.com/tomasztarlowski/mcpshield/releases/tag/v1.4.13) supplies the versions used above.

<details>
<summary>Distribution snapshot and release process</summary>

GitHub recorded 279 clones from 147 unique cloners on December 12-25, 2026. [npm recorded 743 downloads](https://api.npmjs.org/downloads/point/2026-11-26:2026-12-25/mcpshield-dev) on November 26-December 25. CI and repeat installs can contribute to these counts. They do not measure customer registrations.

On `main`, running [the package workflow](.github/workflows/publish.yml) manually checks versions, registry records and builds both packages. Only a published stable GitHub Release with a matching `vX.Y.Z` tag can publish a missing version. Both registries must trust `tomasztarlowski/mcpshield` and `publish.yml` through OIDC. The GitHub environments are `pypi` and `npm`.

</details>

[Python CLI](python/) · [Node.js CLI and SDK](node/) · [Action inputs](action.yml) · [Build status](https://github.com/tomasztarlowski/mcpshield/actions/workflows/ci.yml) · [Privacy](https://mcpshield.dev/privacy) · [Report a security issue](mailto:security@mcpshield.dev) · [MIT license](LICENSE)
