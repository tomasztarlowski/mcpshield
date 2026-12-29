# MCPShield.dev

Follow changes to a public MCP server before and after you connect it. MCPShield reads the server's published tool descriptions, flags suspicious instructions and lets you follow changes to the server over time.

[Check a public server](https://mcpshield.dev/about?utm_source=github) · [Check a local config](https://mcpshield.dev/agentshield?utm_source=github) · [Get a free API key](https://mcpshield.dev/pricing?utm_source=github#free-email)

## Try a public server

These examples use MCPShield's own endpoint. Choose one command. The preview needs no key or payment.

**Python with uv**

```sh
uvx --from mcpshield-dev==1.4.20 mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview
```

**Node.js with npm**

```sh
npx --yes --package=mcpshield-dev@1.4.20 mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview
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

## Check a running tool session with AgentShield Guard

[AgentShield Guard](agentshield-guard-1.4.20.py) is an optional local program for Python 3.11 or later on macOS and Linux. It checks an approved tool list and argument rules before forwarding a call. It can block replies that match suspicious instruction patterns. Only sessions routed through Guard receive these checks.

Review the source and verify the checksum in this release before running the offline self-test.

```sh
echo 'c80a6b560a885d2117e9c7ed214d1afb003873b8da3d0cbdd38c6fe0f3079276  agentshield-guard-1.4.20.py' | shasum -a 256 -c -
python3 -I agentshield-guard-1.4.20.py selftest
```

[Set up a policy](https://mcpshield.dev/agentshield#guard) for one server you control. A trusted local process runs with your permissions. For isolation, review the Linux container option first. Keep untrusted code out of the trusted process mode. A server can change its behavior while its tool list stays the same. Text checks can miss harmful replies or block harmless ones.

## Follow one server for free

1. [Create a free key](https://mcpshield.dev/pricing?utm_source=github#free-email) with your email address. Copy the key when it appears. It is shown once.
2. Open the [dashboard](https://mcpshield.dev/dashboard) and paste your key. Find a server from the [directory](https://mcpshield.dev/directory?utm_source=github) and add a daily check.
3. Review status changes and updates to published details in your dashboard inbox. You can also enable browser notifications.

Free includes one daily HTTPS monitor per key. A daily allowance of 25 API calls is shared by Free keys issued for the same normalized email address. Addresses are unverified. Keep your key safe. Knowing the address alone cannot recover it.

A successful HTTPS response can coexist with an old or incomplete list of tools. Look at **Recorded details** for the separate metadata timestamp. A new complete comparison can show that `tools.calendar.inputSchema` changed, when both versions were observed and which fingerprints differ. Check the release with the publisher before accepting a new reference. That choice affects your own monitor only.

[How monitoring works](https://mcpshield.dev/monitoring?utm_source=github) · [Compare plans](https://mcpshield.dev/pricing?utm_source=github) · [Change feed](https://mcpshield.dev/threats?utm_source=github)

## Use the Node.js SDK

Install `mcpshield-dev` with `npm install --ignore-scripts --save-exact mcpshield-dev@1.4.20`. The package includes TypeScript definitions.

```js
import { scanEndpoint } from "mcpshield-dev";

const result = await scanEndpoint("https://mcpshield.dev/mcp", {
  mode: "mcp-sanitize",
  preview: true,
  apiKey: ""
});
console.log(result.verdict, result.coverage, result.trustScore, result.measurementId);
if (!result.ok) process.exitCode = 1;
```

For authenticated requests, set `MCPSHIELD_API_KEY` through your secret manager and omit both `preview` and `apiKey`. Use `mcpshield account` to check usage after installing the CLI. Keep the key out of source control, URLs and logs.

## Check a server in GitHub Actions

Add this step to a Linux job with Python 3.10 or later. Replace the example URL with a fixed, trusted endpoint. Keep pull request titles, branch names and other untrusted text out of the inputs.

```yaml
- name: Review MCP tool descriptions
  uses: tomasztarlowski/mcpshield@v1.4.20
  with:
    target-url: https://mcpshield.dev/mcp
    mode: mcp-sanitize
    min-score: 85
    sarif-file: mcpshield.sarif
```

The action requires a complete observation, an affirmative verdict for its mode and a score at or above the threshold. A review, a missing score or an offer of paid checks cannot pass. JSON and SARIF share one observation. For production pin the exact reviewed commit. [See the CLI workflow](examples/mcpshield-security-gate.yml) for an example with a separate upload step.

The CLI defaults to `oracle` at 75. The GitHub action defaults to `mcp-sanitize` at 80. Select the same mode and threshold for comparable decisions. Oracle in preview mode only reads history. See [the decision table and migration notes](docs/METHOD.md).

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
| `dev.mcpshield/schema-bridge` | `https://mcpshield.dev/agents/schema-bridge/mcp` | Review draft conversions of A2A and MCP metadata |
| `dev.mcpshield/tdqs-optimizer` | `https://mcpshield.dev/agents/tdqs-optimizer/mcp` | Review the quality of tool definitions |
| `dev.mcpshield/egress-firewall` | `https://mcpshield.dev/agents/egress-firewall/mcp` | Evaluate an outbound data policy |
| `dev.mcpshield/sandbox` | `https://mcpshield.dev/agents/sandbox/mcp` | Check a supported schema, expression or restricted Python snippet |

[Official registry records](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.mcpshield&limit=100) · [Current x402 prices and networks](https://mcpshield.dev/api/x402/pricing) · [Machine-readable guide](https://mcpshield.dev/llms.txt)

</details>

## Add a README badge

Use the [badge builder](https://mcpshield.dev/agentshield?utm_source=github) with a public URL. A badge displays a check result. It does not certify the server. For example, this Markdown links to the scanner.

```md
[![MCPShield check](https://mcpshield.dev/agents/shield/badge.svg?url=https%3A%2F%2Fmcpshield.dev%2Fmcp)](https://mcpshield.dev/about)
```

## Research and releases

The [December snapshot and correction](docs/MCP_SECURITY_REPORT_2026.md) preserves the original aggregate counts and explains why an alert cannot establish a compromise. [The current methodology](docs/METHOD.md) describes the evidence, limits, and decision rules.

Find this project's CLI under **mcpshield-dev** on [PyPI](https://pypi.org/project/mcpshield-dev/) and [npm](https://www.npmjs.com/package/mcpshield-dev). The [v1.4.20 release](https://github.com/tomasztarlowski/mcpshield/releases/tag/v1.4.20) supplies the versions used above.

<details>
<summary>Distribution snapshot and release process</summary>

GitHub recorded 279 clones from 147 unique cloners on December 12-25, 2026. [npm recorded 743 downloads](https://api.npmjs.org/downloads/point/2026-11-26:2026-12-25/mcpshield-dev) on November 26-December 25. CI and repeat installs can contribute to these counts. They do not measure customer registrations.

On `main`, running [the package workflow](.github/workflows/publish.yml) manually checks versions, registry records and builds both packages. Only a published stable GitHub Release with a matching `vX.Y.Z` tag can publish a missing version. Both registries must trust `tomasztarlowski/mcpshield` and `publish.yml` through OIDC. The GitHub environments are `pypi` and `npm`.

</details>

[Python CLI](python/) · [Node.js CLI and SDK](node/) · [Action inputs](action.yml) · [Build status](https://github.com/tomasztarlowski/mcpshield/actions/workflows/ci.yml) · [Privacy](https://mcpshield.dev/privacy) · [Report a security issue](mailto:security@mcpshield.dev) · [MIT license](LICENSE)
