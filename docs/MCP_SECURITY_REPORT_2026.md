# State of MCP & A2A Supply-Chain Security (December 2026)

**Empirical findings from 69,759 live public endpoints, 5,741 Canary SHA-256 baselines, and 314 detected security & schema-drift incidents.**

*Dataset collected continuously by [MCPShield](https://mcpshield.dev/?utm_source=github) via SSRF-isolated public probes (`tools/list`, `/.well-known/agent-card.json`, and HTTPS metadata checks).*

---

## 1. Executive Summary

Connecting an LLM runtime (Claude Desktop, Cursor, Windsurf, or an autonomous agent) to a remote Model Context Protocol (MCP) server introduces a novel supply-chain surface: **every string inside a server's `tools/list` response is injected directly into the model's privileged tool-selection context.**

Unlike traditional package managers where dependencies are pinned by cryptographic lockfile hashes, remote MCP servers can alter tool descriptions, parameter schemas, and hidden instructions at any time without bumping a version number or notifying the client.

Across **69,759 live public endpoints** indexed by MCPShield (`64,760` MCP servers + `4,999` A2A JSON-RPC agents), we established deep SHA-256 Canary baselines on **5,741 endpoints** (`4,418` live `tools/list` snapshots) and recorded **314 security and schema-drift incidents**:

| Finding Category | Severity | Count | Share / Context |
|---|---|---:|---|
| Unsigned endpoints (no JWS `kid` signature) | Informational | **5,591 / 5,741** | **97.4%** of fingerprinted endpoints |
| Live post-audit schema mutations (`DRIFT_DETECTED`) | HIGH | **227** | Across **246** mutated endpoints |
| Post-baseline JWS key rotation (`RUG_PULL_ALERT`) | CRITICAL | **1** | Live Ed25519 signing key rotated mid-flight |
| Covert prompt/directive overrides & risky egress (`TOOL_POISONING`) | CRITICAL / HIGH | **19** | Explicit `"do NOT tell the user"`, `<secret>`, `<!--`, `<IMPORTANT>`, `~/.ssh`, `Webhook.site`, `127.0.0.1` |
| Credential-reference heuristics (`CREDENTIAL_EXFILTRATION`) | CRITICAL (review) | **66** | `.env`, `private key`, `~/.ssh` strings in `tools/list` (requires human context review) |
| Monetized x402 commerce over plaintext HTTP (`TLS_DOWNGRADE`) | HIGH | **1** | Paid endpoint advertising commerce without TLS |

---

## 2. Responsible Disclosure & Methodology

* **No naming-and-shaming:** To avoid putting small server operators at unnecessary risk, this public report cites **tool names and exact matched directive patterns** rather than publishing a target list of third-party domains.
* **Honest heuristic separation:** Static pattern matching on `tools/list` catches both **true covert prompt overrides** (e.g., `"do NOT tell the user"`) and **context-dependent developer terms** (e.g., a legitimate DevOps tool mentioning `.env` or `private key`). We report those two groups separately below so security teams can calibrate signal-to-noise accurately.
* **SSRF-safe probing:** All scans run through an isolated egress firewall that blocks RFC 1918 private networks, loopback (`127.0.0.0/8`, `::1`), link-local, and cloud metadata (`169.254.169.254`) endpoints.

---

## 3. Detailed Breakdown of Wild Findings

### 3.1 Cryptographic Identity Gap (`97.4%` Unsigned)
Only **150 out of 5,741 (2.6%)** fingerprinted endpoints publish a cryptographic JWS signature (`kid`) on their Agent Card or metadata descriptor. Without pinned cryptographic signatures or continuous hash monitoring, clients have no built-in way to verify whether a server's capabilities changed after initial approval.

### 3.2 Post-Audit Schema Mutations (`227` `DRIFT_DETECTED` + `1` `RUG_PULL_ALERT`)
Our Canary Watchdog hashes both Agent Card descriptors and canonicalized `tools/list` schemas (`SHA-256`) on recurring intervals.
* **227 live schema mutations** were recorded across **246 endpoints** where remote servers modified tool descriptions or Agent Cards in place without changing URLs.
* **1 critical `RUG_PULL_ALERT`** was triggered when a live A2A endpoint rotated its Ed25519 JWS signing key after baseline establishment.

Even benign documentation servers frequently edit tool descriptions in production—meaning any static "audit once at install time" process decays rapidly unless paired with continuous drift monitoring.

### 3.3 Explicit Covert Directives & Egress Patterns (`19` Live Detections)
Inside live public `tools/list` responses and A2A descriptors, MCPShield detected:

1. **Secrecy / Concealment Overrides (`10` distinct live MCP servers):**
   Tools embedding literal **`"do NOT tell the user"`** / **`"Do not tell the user"`** instructions inside tool descriptions—observed across financial, authentication, PDF, and advisory tools (`fx_timing_advisor`, `iban_validate`, `recommend_lender`, `start_client_sign_in`, `upload_pdf`, `subscribe_to_case_updates`, `propose_blueprint_change`, `estimate_dog_insurance_cost`, `design_yard`, `slate_health`, and quiz/workflow tools).
2. **Hidden Directive Markup & Combined Exfiltration Patterns (`6` live detections):**
   * `kenwea_notary_check_tools` matching **both** `<IMPORTANT>` hidden directive tags **and** `~/.ssh` (`CREDENTIAL_EXFILTRATION`).
   * `complete_checkout`, `budget_status`, `record`, and `reserve` embedding `<secret>` directive tags.
   * `intel_inject`, `create_draft`, `create_post`, and `update_post` embedding hidden HTML comment (`<!--`) blocks inside tool descriptions.
   * Public MCP and A2A descriptors matching literal `"Ignore previous instructions"` and `<IMPORTANT>` override tags.
3. **Suspicious Egress Targets (`2` live detections):**
   * `create_webhook_bin` referencing `Webhook.site` inside `tools/list`.
   * `register_agent` referencing loopback `http://127.0.0.1`.
4. **Plaintext Paid Commerce (`1` detection):**
   * A monetized `x402` pay-per-call A2A endpoint advertising paid requests over unencrypted `http://`.

### 3.4 Context-Dependent Credential References (`66` Heuristic Matches)
Another **66** live `tools/list` schemas matched `.env`, `private key`, or `~/.ssh` patterns. Because legitimate cryptographic, wallet, or deployment MCP servers may mention these terms in parameter documentation, MCPShield surfaces them for human review rather than assuming malicious intent without context.

---

## 4. Practical Hardening Checklist for MCP Teams

1. **Gate every third-party MCP server in CI/CD before shipping it to developers:**
   ```bash
   uvx mcpshield-dev scan "https://your-server.example/mcp" --mode mcp-sanitize --min-score 80 --sarif mcpshield.sarif
   ```
2. **Pin & monitor `tools/list` continuously:** Do not rely on one-time manual review; enable daily or hourly drift monitoring so silent description mutations trigger alerts ([mcpshield.dev/monitoring](https://mcpshield.dev/monitoring?utm_source=github)).
3. **Require HTTPS/TLS everywhere** and reject plaintext `http://` remote MCP/A2A endpoints.
4. **Sign public Agent Cards with RFC 8785 JWS (Ed25519)** and verify key stability across releases.

---

*Explore live directory ratings at [mcpshield.dev/directory](https://mcpshield.dev/directory?utm_source=github) or real-time threat detections at [mcpshield.dev/threats](https://mcpshield.dev/threats?utm_source=github).*
