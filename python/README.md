# MCPShield.dev for Python

Inspect public MCP tool definitions and A2A metadata. The CLI uses the Python standard library. Requires Python 3.9 or later.

```sh
uvx --from https://mcpshield.dev/downloads/mcpshield_dev-1.4.25-py3-none-any.whl mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview --json --sarif report.sarif
```

Alternatively install in a virtual environment.

```sh
python3 -m pip install --only-binary=:all: https://mcpshield.dev/downloads/mcpshield_dev-1.4.25-py3-none-any.whl
mcpshield --version
mcpshield scan https://mcpshield.dev/mcp --mode mcp-sanitize --preview
```

Run `mcpshield account` to see your key's usage. The optional JSON output may include a receipt and the raw service response. Keep it out of public logs.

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

## Inspect saved tool definitions offline

Save a `tools/list` response as `tools.json`. The manifest command reads definitions as data and makes no network requests. It does not start a local server. Its [published test set](https://mcpshield.dev/benchmark) includes misses and false alarms.

```sh
mcpshield manifest tools.json --report scan.json --sarif scan.sarif --pdf scan.pdf
```

To sign local files, install the optional signing extra. Use a private directory for this example and keep the private key out of source control.

```sh
python3 -m pip install 'mcpshield-dev[signing]==1.4.25'
mcpshield keygen --private-key local.pem --public-key local.pub
mcpshield manifest tools.json --report signed.json --sign-key local.pem
mcpshield verify signed.json --signature signed.json.sig --public-key local.pub
```

A valid signature identifies the signing key and protects file integrity. Anyone who controls the signing key can sign a report. Share the public key through a trusted channel.

## Monitor changes

[Create a Free key](https://mcpshield.dev/pricing#free-email) and [follow a server](https://mcpshield.dev/dashboard). Free includes one daily HTTPS monitor per key. The 25 daily API units are shared across Free keys issued for the same normalized email address. We do not verify ownership of that address. Each key has separate private history. Save the one-time recovery code separately. The remaining count for one key is an upper bound.

In **Recorded details**, check the time and coverage of the metadata observation separately from the HTTPS result. Review field names and fingerprints against the publisher's release notes before accepting your own reference. The monitor never runs the target's tools.

[Assessment method](https://mcpshield.dev/threats#method) · [Client and CI source](https://github.com/tomasztarlowski/mcpshield) · [Terms](https://mcpshield.dev/terms) · [Report a problem](mailto:security@mcpshield.dev)
