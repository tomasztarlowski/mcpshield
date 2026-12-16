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
SERVER_VERSION = "1.0.1"
PROTOCOL_VERSION = "2025-03-26"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "route_a2a_agents",
        "title": "Route & Rank Verified A2A/MCP Agents",
        "description": (
            "Rank live verified A2A, MCP, and x402 agents for a task. Returns a free top-1 preview "
            "or full ranked results when a valid x402_payment header is supplied."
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
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Task or skill query (e.g. 'web scraping', 'security audit')",
                },
                "max_price_usd": {
                    "type": "number",
                    "description": "Optional max price per call in USD",
                },
                "x402_payment": {
                    "type": "string",
                    "description": "Optional Base64 x402 v2 X-PAYMENT proof to unlock full ranking",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "preview_live_agent_index",
        "title": "Preview Live Agent Intelligence Index",
        "description": (
            "Return live online agent count, 3 verified sample agents, and x402 v2 pricing "
            "(Base, Arbitrum, Polygon, Solana USDC, TRON USDT) for the full intelligence feed."
        ),
        "annotations": {
            "title": "Preview Live Agent Intelligence Index",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "x402_payment": {
                    "type": "string",
                    "description": "Optional Base64 x402 v2 X-PAYMENT proof to unlock full feed",
                },
            },
        },
    },
    {
        "name": "audit_agent_security_preview",
        "title": "7-Dimension A2A & MCP Security Conformance Audit",
        "description": (
            "Preview the 7-dimension A2A/MCP security conformance audit (TLS, A2A v1.0, RFC 8785 JWS, "
            "SSRF, RPC Hygiene, Prompt Injection, x402) or execute a full paid audit with x402_payment."
        ),
        "annotations": {
            "title": "7-Dimension A2A & MCP Security Conformance Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target agent URL to audit"},
                "x402_payment": {
                    "type": "string",
                    "description": "Optional Base64 x402 v2 X-PAYMENT proof to run full audit",
                },
            },
            "required": ["url"],
        },
    },
    {
        "name": "scan_mcp_tool_poisoning",
        "title": "Scan Remote MCP Server for Tool-Poisoning & Prompt Injection",
        "description": (
            "Scan a remote MCP server's tools/list for tool-poisoning, hidden prompt-injection directives, "
            "credential exfiltration, Unicode stego, and unsafe execution schemas ($0.008 USDC via x402, "
            "free preview without payment)."
        ),
        "annotations": {
            "title": "Scan Remote MCP Server for Tool-Poisoning & Prompt Injection",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target remote MCP server URL (e.g. https://example.com/mcp)",
                },
                "x402_payment": {
                    "type": "string",
                    "description": "Optional Base64 x402 v2 X-PAYMENT proof ($0.008 USDC) to run full live scan",
                },
            },
            "required": ["url"],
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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCPShield STDIO-to-Streamable-HTTP MCP bridge & CLI (https://mcpshield.dev)"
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
    args = parser.parse_args()
    if args.preview_scan:
        run_preview_scan(args.preview_scan)
    else:
        run_stdio_bridge(args.endpoint)


if __name__ == "__main__":
    main()
