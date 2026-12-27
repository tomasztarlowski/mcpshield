# December 2026 directory snapshot and correction

## Correction on 27 December 2026

The original report described matches as incidents and the presence of a key identifier as evidence about signatures. Those labels overstated what the observations established. The numbers below preserve the original aggregate report. They have not been independently reproduced from the underlying endpoints.

| Historical count | What was recorded |
| --- | --- |
| 69,759 | Directory listings in that snapshot, including 64,760 MCP and 4,999 A2A entries |
| 5,741 | Saved Canary references |
| 5,591 | References without a recorded signing key identifier |
| 227 | Changes to an observed descriptor or schema |
| 1 | Change of signing key identifier |
| 19 | Matches involving instruction text or outbound destinations |
| 66 | References to credentials that need context |
| 1 | A transport signal involving payment metadata |

The last five rows total 314 records under the former rules. A single endpoint can have several records. A match can come from documentation, a normal deployment or a planned key rotation. Lack of a recorded identifier cannot prove that a signature was absent. A directory listing does not establish a successful tool call.

Five comparisons in the wider retained history were withdrawn on 27 December after a limit on the stored definitions produced apparent additions. There is no reliable mapping from those corrections to this aggregate snapshot. Subtracting five from this table would invent precision.

For current information, use [the change timeline](https://mcpshield.dev/threats), [the observation list](https://mcpshield.dev/leaderboard) and [the scope of each check](METHOD.md). To request a correction, send the public record ID and a public change note to [security@mcpshield.dev](mailto:security@mcpshield.dev). Please omit private logs and credentials.
