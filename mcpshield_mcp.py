#!/usr/bin/env python3
"""Zero-dependency STDIO-to-Streamable-HTTP MCP bridge & CLI for MCPShield (https://mcpshield.dev)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request

DEFAULT_ENDPOINT = os.getenv("MCPSHIELD_ENDPOINT", "https://mcpshield.dev/mcp")


def _post_jsonrpc(endpoint: str, payload: dict) -> dict | None:
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "mcpshield-mcp-bridge/1.0.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        if resp.status == 202:
            return None
        body = resp.read().decode("utf-8").strip()
        return json.loads(body) if body else None


def run_stdio_bridge(endpoint: str) -> None:
    """Forward newline-delimited MCP JSON-RPC frames between STDIO and MCPShield Streamable HTTP."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            reply = _post_jsonrpc(endpoint, msg)
        except Exception as exc:
            if "id" in msg:
                reply = {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32000, "message": f"Upstream MCPShield error: {exc}"},
                }
            else:
                reply = None
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def run_preview_scan(target_url: str, base_url: str = "https://mcpshield.dev") -> None:
    q = urllib.parse.urlencode({"url": target_url, "preview": "1"})
    url = f"{base_url.rstrip('/')}/api/x402/mcp-sanitize?{q}"
    req = urllib.request.Request(url, headers={"User-Agent": "mcpshield-mcp-bridge/1.0.0"})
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
