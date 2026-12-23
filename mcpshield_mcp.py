#!/usr/bin/env python3
"""Zero-dependency STDIO-to-Streamable-HTTP MCP bridge & CLI for MCPShield (https://mcpshield.dev)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_ENDPOINT = os.getenv("MCPSHIELD_ENDPOINT", "https://mcpshield.dev/mcp")
SERVER_VERSION = "1.4.13"
PROTOCOL_VERSION = "2025-03-26"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "scan_mcp_tool_poisoning",
        "title": "Scan Remote MCP Server for Tool-Poisoning",
        "description": (
            "Inspect a remote MCP server's tools/list definitions for tool-poisoning, hidden "
            "prompt-injection directives, credential exfiltration, Unicode steganography, and "
            "unsafe execution schemas. Use when auditing an external MCP server before connecting "
            "to it. Do NOT use for general A2A Agent Card/TLS/JWS audits (call audit_agent_conformance "
            "instead) or for fetching regular web pages (call sanitize_web_markdown instead). "
            "Returns a free detector preview by default, or runs a full live scan when a valid "
            "x402_payment ($0.008 USDC) is supplied."
        ),
        "annotations": {
            "title": "Scan Remote MCP Server for Tool-Poisoning",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "minLength": 8,
                    "maxLength": 1024,
                    "description": "Public HTTP/HTTPS endpoint of the remote MCP server (e.g. https://example.com/mcp).",
                },
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.008 USDC) to execute the live remote scan.",
                },
            },
            "required": ["url"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "target_url": {"type": "string"},
                "detectors": {"type": "array", "items": {"type": "string"}},
                "report": {"type": "object"},
                "receipt": {"type": "object"},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "sanitize_web_markdown",
        "title": "Fetch & Sanitize Web Page to Safe Markdown",
        "description": (
            "Fetch a public HTTP/HTTPS web page through an SSRF-isolated firewall, convert HTML "
            "to clean Markdown, neutralize embedded prompt-injection directives, and redact PII "
            "(emails, phones, JWTs, API keys). Use when an agent needs to read untrusted web "
            "content safely. Do NOT use to scan MCP tool schemas (call scan_mcp_tool_poisoning "
            "instead) or audit A2A Agent Cards (call audit_agent_conformance instead). Returns a "
            "free 360-character sanitized preview by default, or full Markdown with x402_payment ($0.002 USDC)."
        ),
        "annotations": {
            "title": "Fetch & Sanitize Web Page to Safe Markdown",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "minLength": 8,
                    "maxLength": 1024,
                    "description": "Public HTTP/HTTPS web page URL to fetch and sanitize.",
                },
                "redact_pii": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to redact emails, phone numbers, JWTs, and API keys from the output.",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": 256,
                    "maximum": 100000,
                    "default": 24000,
                    "description": "Maximum character length of the returned sanitized Markdown (256-100000).",
                },
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.002 USDC) for full Markdown output.",
                },
            },
            "required": ["url"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "target_url": {"type": "string"},
                "title": {"type": "string"},
                "preview_excerpt": {"type": "string"},
                "markdown": {"type": "string"},
                "word_count": {"type": "integer"},
                "injections_stripped_count": {"type": "integer"},
                "pii_redacted_count": {"type": "integer"},
                "safety_verdict": {"type": "string"},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "audit_agent_conformance",
        "title": "Audit A2A/MCP Agent 7-Dimension Conformance",
        "description": (
            "Run a 7-dimension security and protocol conformance audit (TLS, A2A v1.0 Agent Card "
            "schema, RFC 8785 Ed25519 JWS signatures, SSRF hygiene, JSON-RPC resilience, prompt "
            "injection, and x402 payment safety) against a public agent URL. Use when evaluating "
            "overall trustworthiness of an A2A or hybrid agent endpoint. Do NOT use solely for "
            "MCP tools/list poisoning checks (call scan_mcp_tool_poisoning instead) or x402 "
            "invoice/wallet verification (call verify_x402_payment instead). Returns a free audit "
            "checklist preview by default, or executes the full 7D audit with x402_payment ($0.01 USDC)."
        ),
        "annotations": {
            "title": "Audit A2A/MCP Agent 7-Dimension Conformance",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "minLength": 8,
                    "maxLength": 1024,
                    "description": "Public HTTP/HTTPS base URL of the target A2A/MCP agent to audit.",
                },
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.01 USDC) to run the full 7D audit.",
                },
            },
            "required": ["url"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "target_url": {"type": "string"},
                "checks": {"type": "array", "items": {"type": "string"}},
                "report": {"type": "object"},
                "receipt": {"type": "object"},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "verify_x402_payment",
        "title": "Verify Pre-Payment x402 Invoice & Wallet Risk",
        "description": (
            "Evaluate an HTTP 402 / x402 payment invoice, recipient wallet address (EVM, Solana, "
            "or TRON), token contract, price ceiling, and counterparty reputation before sending "
            "on-chain funds, returning an ALLOW, REVIEW, or BLOCK verdict. Use before an agent "
            "executes an x402 micropayment. Do NOT use for general A2A conformance audits (call "
            "audit_agent_conformance instead) or agent discovery (call route_a2a_agents instead). "
            "Supply at least one of url, pay_to, or payment_required_header. Returns a free "
            "verdict preview by default, or full reasons and counterparty telemetry with x402_payment ($0.003 USDC)."
        ),
        "annotations": {
            "title": "Verify Pre-Payment x402 Invoice & Wallet Risk",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "url": {
                    "type": "string",
                    "format": "uri",
                    "maxLength": 1024,
                    "description": "Optional public x402 endpoint URL to probe for HTTP 402 challenges.",
                },
                "pay_to": {
                    "type": "string",
                    "maxLength": 128,
                    "description": "Optional recipient EVM (0x...), Solana (Base58), or TRON (T...) wallet address.",
                },
                "network": {
                    "type": "string",
                    "maxLength": 64,
                    "description": "Optional CAIP-2 network ID or chain label (e.g. 'eip155:8453', 'Base', 'Solana', 'TRON').",
                },
                "amount_usdc": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1000000,
                    "description": "Optional invoice amount in USDC/USDT.",
                },
                "max_price_usd": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1000000,
                    "description": "Optional buyer maximum acceptable price ceiling in USD.",
                },
                "payment_required_header": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64-encoded Payment-Required HTTP 402 header to inspect.",
                },
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.003 USDC) for full detailed verdict.",
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "verdict": {"type": "string", "enum": ["ALLOW", "REVIEW", "BLOCK"]},
                "risk_score": {"type": "integer"},
                "reasons_count": {"type": "integer"},
                "reasons": {"type": "array", "items": {"type": "object"}},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "route_a2a_agents",
        "title": "Route & Rank Verified A2A/MCP Agents",
        "description": (
            "Search and rank live, online A2A, MCP, and x402 agents that match a specific task "
            "or capability query, scored by skill relevance, latency, reputation, and price ceiling. "
            "Use when choosing the best external agent for a concrete task. Do NOT use for global "
            "index counts or browsing the full live directory (call get_agent_index_stats instead). "
            "Returns a free top-1 recommendation teaser by default, or full ranked top-5 results "
            "when x402_payment ($0.005 USDC) is supplied."
        ),
        "annotations": {
            "title": "Route & Rank Verified A2A/MCP Agents",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 2,
                    "maxLength": 256,
                    "description": "Task, domain, or capability query (e.g. 'security audit', 'web scraping', 'DeFi oracle').",
                },
                "max_price_usd": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1000,
                    "description": "Optional maximum acceptable price per call in USD.",
                },
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.005 USDC) to unlock full top-5 ranking.",
                },
            },
            "required": ["query"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "query": {"type": "string"},
                "evaluated_agents": {"type": "integer"},
                "top_teaser": {"type": "array", "items": {"type": "object"}},
                "recommendations": {"type": "array", "items": {"type": "object"}},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
    {
        "name": "get_agent_index_stats",
        "title": "Get Live Agent Index Statistics & Feed",
        "description": (
            "Return aggregate live online A2A/MCP/x402 agent counts, 3 verified sample endpoints, "
            "and multi-chain x402 pricing (Base, Arbitrum, Polygon, Solana USDC, TRON USDT) for "
            "exporting the complete live directory. Use when checking network coverage or fetching "
            "the full agent index snapshot. Do NOT use to search or rank agents for a specific task "
            "(call route_a2a_agents instead). Returns a free 3-agent summary by default, or the full "
            "online agent directory when x402_payment ($0.01 USDC) is supplied."
        ),
        "annotations": {
            "title": "Get Live Agent Index Statistics & Feed",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "x402_payment": {
                    "type": "string",
                    "maxLength": 8192,
                    "description": "Optional Base64 x402 v2 X-PAYMENT / PAYMENT-SIGNATURE proof ($0.01 USDC) to unlock the full live directory.",
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["free_preview", "paid_x402_mcp", "payment_required", "error"]},
                "total_live_agents": {"type": "integer"},
                "sample_agents": {"type": "array", "items": {"type": "object"}},
                "agents": {"type": "array", "items": {"type": "object"}},
                "upgrade_via_x402": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["mode"],
        },
    },
]


def _post_jsonrpc(endpoint: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": f"mcpshield-mcp-bridge/{SERVER_VERSION}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        if resp.status == 202:
            return None
        body = resp.read().decode("utf-8").strip()
        return json.loads(body) if body else None


def handle_local_or_remote(msg: dict[str, Any], endpoint: str) -> dict[str, Any] | None:
    """Handle MCP handshake & tool discovery locally (offline-safe) and forward tools/call to MCPShield."""
    method = str(msg.get("method") or "")
    req_id = msg.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "mcpshield",
                    "version": SERVER_VERSION,
                },
            },
        }
    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    try:
        return _post_jsonrpc(endpoint, msg)
    except Exception as exc:
        if "id" in msg:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": f"Upstream MCPShield error: {exc}"},
            }
        return None


def run_stdio_bridge(endpoint: str) -> None:
    """Serve MCP over newline-delimited STDIO with offline introspection and live remote execution."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        reply = handle_local_or_remote(msg, endpoint)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def run_preview_scan(target_url: str, base_url: str = "https://mcpshield.dev") -> None:
    q = urllib.parse.urlencode({"url": target_url, "preview": "1"})
    url = f"{base_url.rstrip('/')}/api/x402/mcp-sanitize?{q}"
    req = urllib.request.Request(url, headers={"User-Agent": f"mcpshield-mcp-bridge/{SERVER_VERSION}"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(resp.read().decode("utf-8"))


def _fetch_json(url: str, headers: dict[str, str] | None = None, timeout: int = 25) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": f"mcpshield-ci-gate/{SERVER_VERSION}"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_ci_gate(
    target_url: str,
    *,
    mode: str = "mcp-sanitize",
    min_score: int = 80,
    sarif_out: str | None = None,
    summary_out: str | None = None,
    x402_payment: str | None = None,
    base_url: str = "https://mcpshield.dev",
) -> int:
    """Run MCPShield CI Security Gate, optionally writing SARIF 2.1.0 and GitHub Job Summary."""
    base = base_url.rstrip("/")
    mode_norm = (mode or "mcp-sanitize").strip().lower()
    headers: dict[str, str] = {}
    params: dict[str, str] = {"url": target_url}
    if x402_payment and x402_payment.strip():
        headers["X-PAYMENT"] = x402_payment.strip()
    else:
        params["preview"] = "1"

    path_map = {
        "mcp-sanitize": "/api/x402/mcp-sanitize",
        "audit": "/api/x402/audit",
        "tdqs": "/agents/tdqs-optimizer/analyze",
        "full-cert": "/api/x402/full-certification",
    }
    if mode_norm not in path_map:
        print(f"Unsupported --mode: {mode_norm}", file=sys.stderr)
        return 2

    query_url = f"{base}{path_map[mode_norm]}?{urllib.parse.urlencode(params)}"
    data = _fetch_json(query_url, headers=headers)

    score = 0
    grade = "N/A"
    verdict = "UNKNOWN"
    findings_count = 0

    if mode_norm == "mcp-sanitize":
        src = data.get("report") if isinstance(data.get("report"), dict) else (data.get("live_teaser") or data)
        score = int(round(float(src.get("trust_score", data.get("trust_score", 0)) or 0)))
        grade = str(src.get("grade") or data.get("grade") or "N/A")
        verdict = str(src.get("verdict") or data.get("verdict") or "UNKNOWN")
        findings_count = int(src.get("findings_count", len(src.get("findings") or [])) or 0)
    elif mode_norm == "audit":
        src = data.get("report") if isinstance(data.get("report"), dict) else (data.get("live_teaser") or data)
        score = int(round(float(src.get("score", data.get("score", 0)) or 0)))
        grade = str(src.get("grade") or data.get("grade") or "N/A")
        verdict = str(src.get("verdict") or data.get("verdict") or "UNKNOWN")
        findings_count = int(src.get("findings_count", len(src.get("findings") or [])) or 0)
    elif mode_norm == "tdqs":
        src = data.get("report") if isinstance(data.get("report"), dict) else data
        tdqs_val = float(src.get("average_tdqs", 0.0) or 0.0)
        score = int(round((tdqs_val / 5.0) * 100.0))
        grade = str(src.get("grade") or "N/A")
        verdict = "PASS" if score >= min_score else "REVIEW"
        findings_count = int(src.get("defects_count", 0) or 0)
    else:
        dossier = data.get("dossier") if isinstance(data.get("dossier"), dict) else {}
        if dossier:
            a7 = dossier.get("audit_7d") or {}
            ms = dossier.get("mcp_sanitizer") or {}
            s1 = float(a7.get("score", 100) or 100)
            s2 = float(ms.get("trust_score", 100) or 100)
            score = int(round(min(s1, s2)))
            grade = str(ms.get("grade") or a7.get("grade") or "A")
            verdict = "BLOCK" if str(ms.get("verdict") or "") == "BLOCK" else ("PASS" if score >= min_score else "REVIEW")
            findings_count = len(a7.get("findings") or []) + len(ms.get("findings") or [])
        else:
            score = 100
            grade = "PREVIEW"
            verdict = "PREVIEW_READY"
            findings_count = 0

    if sarif_out:
        sarif_doc: dict[str, Any]
        if mode_norm in {"mcp-sanitize", "audit"}:
            s_params = dict(params)
            s_params["format"] = "sarif"
            sarif_url = f"{base}{path_map[mode_norm]}?{urllib.parse.urlencode(s_params)}"
            sarif_doc = _fetch_json(sarif_url, headers=headers)
        else:
            results = []
            if findings_count > 0 or verdict == "BLOCK":
                results.append(
                    {
                        "ruleId": f"MCPSHIELD_{mode_norm.upper()}",
                        "level": "error" if verdict == "BLOCK" else "warning",
                        "message": {"text": f"MCPShield {mode_norm}: score={score}/100 ({grade}, {verdict}), findings={findings_count}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_url}}}],
                    }
                )
            sarif_doc = {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": f"MCPShield ({mode_norm})",
                                "version": SERVER_VERSION,
                                "informationUri": f"{base}/about",
                                "rules": [],
                            }
                        },
                        "results": results,
                    }
                ],
            }
        with open(sarif_out, "w", encoding="utf-8") as fh:
            json.dump(sarif_doc, fh, indent=2)

    q_enc = urllib.parse.quote(target_url, safe="")
    summary_md = "\n".join(
        [
            f"### MCPShield Security Gate (`{mode_norm}`)",
            "",
            f"[![MCPShield 7D Trust Badge]({base}/agents/shield/badge.svg?url={q_enc})]({base}/about)",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| **Target URL** | `{target_url}` |",
            f"| **Score** | `{score}/100` (min `{min_score}`) |",
            f"| **Grade** | `{grade}` |",
            f"| **Verdict** | `{verdict}` |",
            f"| **Findings** | `{findings_count}` |",
            "",
            f"[Open Live Scanner & Badges]({base}/about?url={q_enc}&mode={mode_norm}#scanner) · [Live Trust Directory]({base}/directory)",
            "",
        ]
    )
    if summary_out:
        with open(summary_out, "w", encoding="utf-8") as fh:
            fh.write(summary_md)
    gh_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_md + "\n")

    gh_output = os.getenv("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            fh.write(f"score={score}\n")
            fh.write(f"grade={grade}\n")
            fh.write(f"verdict={verdict}\n")
            fh.write(f"findings-count={findings_count}\n")

    result_obj = {
        "target_url": target_url,
        "mode": mode_norm,
        "score": score,
        "min_score": min_score,
        "grade": grade,
        "verdict": verdict,
        "findings_count": findings_count,
        "passed": (score >= min_score and verdict != "BLOCK"),
    }
    print(json.dumps(result_obj, indent=2))
    return 0 if result_obj["passed"] else 1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCPShield STDIO-to-Streamable-HTTP MCP bridge, CLI & CI Security Gate (https://mcpshield.dev)"
    )
    parser.add_argument(
        "--endpoint",
        default=DEFAULT_ENDPOINT,
        help="Remote MCPShield Streamable-HTTP endpoint (default: https://mcpshield.dev/mcp)",
    )
    parser.add_argument(
        "--preview-scan",
        metavar="MCP_URL",
        help="Run a free MCP Tool-Poisoning Sanitizer preview against a remote MCP URL",
    )
    parser.add_argument(
        "--ci-gate",
        metavar="TARGET_URL",
        help="Run CI security gate against a public MCP/A2A endpoint (exits non-zero if below --min-score or BLOCK)",
    )
    parser.add_argument(
        "--mode",
        choices=["mcp-sanitize", "audit", "tdqs", "full-cert"],
        default="mcp-sanitize",
        help="Security gate scan mode (default: mcp-sanitize)",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=80,
        help="Minimum passing score 0-100 (default: 80)",
    )
    parser.add_argument(
        "--sarif-out",
        metavar="PATH",
        help="Optional output path for SARIF 2.1.0 report",
    )
    parser.add_argument(
        "--summary-out",
        metavar="PATH",
        help="Optional output path for Markdown summary",
    )
    parser.add_argument(
        "--x402-payment",
        default=os.getenv("MCPSHIELD_X402_PAYMENT", ""),
        help="Optional Base64 x402 v2 X-PAYMENT header for full deep scan unlock",
    )
    args = parser.parse_args()
    if args.ci_gate:
        sys.exit(
            run_ci_gate(
                args.ci_gate,
                mode=args.mode,
                min_score=args.min_score,
                sarif_out=args.sarif_out,
                summary_out=args.summary_out,
                x402_payment=args.x402_payment or None,
            )
        )
    elif args.preview_scan:
        run_preview_scan(args.preview_scan)
    else:
        run_stdio_bridge(args.endpoint)


if __name__ == "__main__":
    main()
