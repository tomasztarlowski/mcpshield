# Security and privacy

Contact [security@mcpshield.dev](mailto:security@mcpshield.dev) to report a security problem privately. Include the affected release, command or public route, time in UTC and a minimal redacted example. Leave out credentials, customer records and live payment data.

[Disclosure policy](https://mcpshield.dev/security) · [security.txt](https://mcpshield.dev/.well-known/security.txt)

## Boundaries

* The scanner sends a public URL to MCPShield.dev. Use addresses you control or can review with permission. The hosted service records observations, quota counters, alert histories and account records. See [privacy](https://mcpshield.dev/privacy).
* The stdio bridge can list tools offline. It sends a tool call and its supplied arguments to the configured endpoint. Do not send API keys or payment proofs to an untrusted endpoint. The CLI ignores a configured key in preview mode.
* CI scans require a measured result. Pin the reviewed action commit and keep the target fixed. A receipt proves neither server safety nor permission to run a tool. A network error after sending a request may leave its payment state uncertain. Check your usage before retrying.
* MCPShield Guard is a separate local process. Review its source and your policy before launch. The trusted stdio mode runs code with your permissions. Limit sessions to servers you trust. Guard can filter only the traffic explicitly routed through it. See [policy and limits](https://mcpshield.dev/agentshield#guard).
* The outbound policy evaluator only sees the supplied call. The integrating client must enforce the response. A metadata scan has no visibility into a tool's future runtime output.
* For a disputed public observation, include the record ID and a public change note. Previously recorded events can be corrected while retaining the timeline.
