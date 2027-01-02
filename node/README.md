# MCPShield.dev for Node.js

Inspect public MCP tool definitions and A2A metadata. The CLI and ESM SDK use built-in Node.js APIs. Requires Node.js 18 or later.

```sh
npm install --ignore-scripts --prefix . https://mcpshield.dev/downloads/mcpshield-dev-1.4.25.tgz
./node_modules/.bin/mcpshield-dev scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview --json --sarif report.sarif
```

For an application, install with `npm install --ignore-scripts --save-exact https://mcpshield.dev/downloads/mcpshield-dev-1.4.25.tgz`. TypeScript declarations are included.

```js
import { scanEndpoint, asSarif } from "mcpshield-dev";
import { writeFileSync } from "node:fs";

const check = await scanEndpoint("https://mcpshield.dev/mcp", {
  mode: "mcp-sanitize", preview: true, minScore: 80
});
console.log(check.verdict, check.coverage, check.measurementId);
writeFileSync("report.sarif", JSON.stringify(asSarif(check)));
if (!check.ok) process.exitCode = 1;
```

Use `ok` for the combined decision. Read `executionStatus` and `settlementStatus` separately. `trustScore` can be null. `getAccountStatus()` uses the configured key. Do not copy raw reports or receipts into public logs.

## Read the result

The examples use the public MCPShield.dev server. Substitute a public HTTPS endpoint you control or have permission to check. The client sends the URL to MCPShield.dev. Keep personal data, tokens, private hosts and secrets out of the URL.

| Mode | Evidence required for approval | Passing verdict |
| --- | --- | --- |
| `mcp-sanitize` | Complete, non-empty list of advertised tools | `SAFE` |
| `audit` | An A2A card and an observed RPC response meeting the audit policy | `PASS_SECURITY_GATE` |
| `oracle` (default) | Current complete observation and history check | `ALLOW` |

Oracle compares two observations under the same policy. It can approve an unchanged result or an isolated editorial change. For Oracle, omit `--min-score`. A numeric threshold cannot approve its current unscored decisions. The CLI checks that the returned fields agree and rejects a different reported endpoint. It relies on HTTPS for this decision. Checking a signed export against a trusted key is a separate step.

Scored modes use a default minimum of 75 in this CLI. A score describes rule results. A review, an unknown verdict or missing evidence fails even at a threshold of zero. Use public URLs without credentials, queries or fragments. API keys work only with `https://mcpshield.dev`.

`--preview` sends no API key. A sanitizer preview can include a measured result. The Oracle preview reads history only, so it cannot approve the endpoint. For a current Oracle decision, supply `MCPSHIELD_API_KEY` through a secret manager and omit `--preview`. A network or export error exits with 2. A completed approval exits with 0. Other decisions, including an incomplete measurement, exit with 1.

`--json --sarif report.sarif` uses one request. Compare `measurement_id` in the JSON with `runs[0].properties.measurement_id` in the file. The client generates that identifier to link the two formats. The service reports execution and settlement separately. A quota unit covers an accepted request and does not guarantee complete evidence.

## Monitor changes

[Create a Free key](https://mcpshield.dev/pricing#free-email) and [follow a server](https://mcpshield.dev/dashboard). Free includes one daily HTTPS monitor per key. The 25 daily API units are shared across Free keys issued for the same normalized email address. We do not verify ownership of that address. Each key has separate private history. Save the one-time recovery code separately. The remaining count for one key is an upper bound.

In **Recorded details**, check the time and coverage of the metadata observation separately from the HTTPS result. Review field names and fingerprints against the publisher's release notes before accepting your own reference. The monitor never runs the target's tools.

[Assessment method](https://mcpshield.dev/threats#method) · [Client and CI source](https://github.com/tomasztarlowski/mcpshield) · [Terms](https://mcpshield.dev/terms) · [Report a problem](mailto:security@mcpshield.dev)
