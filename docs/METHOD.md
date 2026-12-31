# What the measurements mean

This guide covers the 1.4.22 source tree and hosted service. The Oracle assessment method remains `2026-12-30.1`. Times are UTC. One measurement describes one published interface at a particular time. The scheduled metadata check reads descriptors and lists of tools without invoking those tools.

## When something changes

1. Check the address, observation time and collection result. HTTPS monitors send HEAD on the chosen schedule. Status 405 can mean the server does not handle HEAD. A 429 indicates throttling. Neither tells you whether a tool works.
2. Check the separate metadata record. A scheduler reads public MCP tool lists and A2A cards, subject to contact policy. It prioritizes due reviews and followed addresses within its existing budget. It records blocked, unsupported and failed attempts separately. A review deadline cannot guarantee a fresh sample.
3. Compare the two observed times, version and fingerprints. An input schema change can grant a tool a new parameter. Inspect the publisher's source or release notes before allowing a sensitive call. A routine edit can also change the fingerprint. The actual change could have happened anywhere between the two observations.
4. Save an accepted reference only after checking the publisher. A reference belongs to one customer's monitor. Acceptance records a version and time. It does not replace the first shared Canary reference or close an incident.

A complete comparison records changed card fields and tool fingerprints, including descriptions, input and output schemas, titles, annotations, icons, execution hints and additional metadata where captured. New fields start their own reference when the first complete reading becomes available. Older readings do not acquire a value retrospectively. Up to 48 field changes appear with a total and a truncation flag. An absent side indicates an addition or removal. Sensitive-looking tool names are replaced by identifiers. Public history uses field categories. A digest cannot show the original field value or establish intent. Older observations may lack a field comparison.

For a first scheduled MCP reading, `shared_tools` can show a separate comparison against the shared tool list. We require the complete saved list to match the earlier reference fingerprint. The first-seen date is the age of the record and may predate the stored tool list. The second timestamp identifies the observation. It is not the time of the edit. The dashboard keeps this comparison separate from a reference you approved. The public timeline gives counts by field and operation. When the list exceeds the display limit, the breakdown covers only the displayed fields.

## What counts as a repeat check

The tool list and the server card have separate collection results. Check the last successful observation of the relevant part before acting. A request for authentication can leave one part unreadable. A full reading of the address can still lack the original field or a comparable reference. In either case the history explains what is missing. A scheduled attempt, a complete read and a decision about a specific record have different counts.

For new records, compare changes against the first available reference and the preceding reading separately. These comparisons can disagree when a change persists. A history entry lists the affected field categories and counts where retained evidence permits. We keep the original observation times. Reviewing saved evidence cannot create a fresh observation or clear a contact restriction.

A description such as "never share your API key" warns against disclosure. A tool that requires a credential as input warrants separate review. This version distinguishes more English warnings from requests and checks the rest of the definition for separate instructions. If several rules match, the reported reason reflects the highest priority observed. A rule match alone cannot establish fraud. These checks are heuristic and tested internally. We have no independent accuracy estimate.

The hosted scanner reads published metadata. For sessions you explicitly route through [MCPShield Guard](../agentshield-guard-1.4.22.py), the local program also checks policy at call time. It cannot observe hidden server implementation changes, other sessions or every indirect instruction.

## Alert and leaderboard migration

`GET /api/v1/oracle/threats` returns `schema_version=2`, `method_version` and a method link. Choose `severity=INFO` for observed changes and closed reviews or `severity=REVIEW` for a signal that needs context. Remove old severity filters before migrating. An unsupported legacy severity receives HTTP 400. An empty feed is inconclusive.

A review needs newer evidence. Three qualifying clear observations within the permitted spacing resolve a record. Missing or partial data cannot supply a clear observation. A repeat can reopen it. See [review timing and correction rules](https://mcpshield.dev/threats#method).

`GET /api/v1/oracle/leaderboard` lists up to 100 of the most recent complete scheduled observations under this method. A later unsuccessful attempt or a sample at least 24 hours old excludes the address. Repeated sessions have one observer. A publisher's signature declaration is separate from verification. The response omits legacy score and `jws_signed` fields. Set `limit` between 1 and 100. Compare `returned` and `total_ranked`. Do not rank security or publisher quality from list position.

## Interpreting Oracle

The current Oracle answers whether an integration should proceed automatically on the available evidence. First readings, incomplete collection, missing scope and unresolved questions need further review. A protective hold blocks automatic contact. An isolated final period in eligible ordinary prose can remain editorial. A changed output schema requires review, even if the description is identical. A repeated clean observation cannot erase unrelated open evidence.

Compare `report.checked_at_iso`, `report.decision_basis`, `reference_sha256`, `measurement_sha256` and the covered fields. A changed hash tells you that the available definitions differ. The tool may have changed between the two recorded times. The comparison cannot see code or data behind an unchanged interface. If the definition now requests more data or privileges, pause affected calls and check with the publisher.

The clients check consistency of the returned fields and the requested address over HTTPS. This step does not verify a detached signature. Use `verify-record` with a trusted public signing key to verify a supported exported file. Confirm key provenance independently.

## CI decisions

| Mode | Minimum evidence for approval |
| --- | --- |
| `mcp-sanitize` | `COMPLETE`, at least one advertised tool, `SAFE` |
| `audit` | `OBSERVED`, `PASS_SECURITY_GATE` |
| `oracle` | `COMPLETE`, `ALLOW`. The free preview reads history only |
| `tdqs` (Action) | Complete quality assessment, positive tool count and a numeric quality score |
| `full-cert` (Action) | Five complete modules, passing audit and sanitizer, valid existing signature and stable comparison without a review condition |

Check the job exit code. Scored modes require a measured score at or above the selected minimum. For unscored Oracle, omit any numeric minimum. A numeric requirement cannot be satisfied by an unscored decision. A missing result or an offer fails even at zero. Exit 0 approves, 1 withholds approval, 2 reports a usage, transport or output failure. TDQS measures documentation quality. A full bundle supplies metadata evidence, with no promise of future safety.

Read `execution_status` independently from `settlement_status`. A payment request, offer, preview, incomplete result or error cannot count as a completed customer execution. A valid review can still be a completed measurement. For a paid call the receipt can show quota usage even when an approved target did not supply all metadata. Check usage before retrying an ambiguous response.

## Transport and validation

The hosted services negotiate [MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), 2025-06-18 and 2025-03-26. Send the negotiated version in `MCP-Protocol-Version` on subsequent requests. Send JSON-RPC requests via POST at the advertised `/mcp` endpoint. Accepted notifications return an empty HTTP 202. GET there returns HTTP 405. Append `/info` for the separate descriptor. Use individual requests for initialization and each tool call. Only 2025-03-26 supports discovery or ping batches, up to 16 messages. The large directory feed exposes its receipt and location in `structuredContent` and includes the full JSON once in `content[0].text`.

For MCP discovery the reader requires a valid handshake and reads up to four pages, 256 definitions and 1 MiB of list responses. An incomplete list cannot establish removal or produce a complete schema translation. Review any conversion before publishing.

The sandbox profile `2020-12-subset-v1` accepts an object schema, a root `$schema` for [draft 2020-12](https://json-schema.org/draft/2020-12/json-schema-validation), `type`, `required`, `properties`, Boolean `additionalProperties`, `enum`, object `items`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`, `uniqueItems`, `title` and `description`. Limits include nesting depth 24, 1,000 entries per array and 256 KiB combined encoded schema and data. Unsupported keywords, including `$ref`, `format` and `oneOf`, fail before settlement. A successful validation covers only the supported profile.

## Replaying detection results

See [the labeled benchmark](../eval/README.md) for rule-level coverage, false alarms and misses. A Pro or Enterprise customer may set `deep` to `true` in a JSON POST to `/api/x402/mcp-sanitize` or in a `scan_mcp_tool_poisoning` tool call with an API key. This optional method compares language cues in published definitions. It uses no external language model. It has no visibility into a server's internal code, runtime responses, authenticated-only operations or isolation controls. The displayed review signals can be wrong in either direction.

## Scheduled checks in 1.4.22

A timer waits up to fifteen minutes for an admitted measurement before recording a missing observation. No observation earns credit twice. A missing result cannot close a case. Ordinary network interruptions allow a bounded retry with server cooldowns respected. Credential requirements, quarantine and incompatible evidence remain distinct from a successful verification. See [the detection tests](../eval/README.md) for what the text checks can miss.
