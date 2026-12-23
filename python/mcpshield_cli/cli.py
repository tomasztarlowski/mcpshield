#!/usr/bin/env python3
"""MCPShield Zero-Dependency Developer CLI & CI/CD Security Gate.

Usage:
  curl -fsSL https://mcpshield.dev/cli.py | python3 - scan https://your-server.example/mcp
  MCPSHIELD_API_KEY=mcps_... python3 mcpshield.py scan https://... --mode mcp-sanitize --min-score 80 --sarif mcpshield.sarif
  MCPSHIELD_API_KEY=mcps_... python3 mcpshield.py account

Get a FREE API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): https://mcpshield.dev/pricing
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://mcpshield.dev"
CLI_VERSION = "1.4.13"


def _upgrade_banner(base_url: str, *, reason: str = "") -> str:
    pricing = f"{base_url.rstrip('/')}/pricing"
    lines = []
    if reason:
        lines.append(f"  Note: {reason}")
    lines.append(
        f"  -> Get a FREE API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): {pricing}"
    )
    return "\n".join(lines)


def _http_get_json(
    url: str,
    *,
    api_key: str = "",
    timeout: float = 25.0,
    opener: Any = None,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "Accept": "application/json, application/sarif+json",
        "User-Agent": f"mcpshield-cli/{CLI_VERSION}",
    }
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(getattr(resp, "status", 200) or 200)
            return status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except ValueError:
            body = {"detail": raw[:300]}
        return int(exc.code), body


def _extract_metrics(payload: dict[str, Any]) -> tuple[int, str, str, int, dict[str, Any] | None]:
    """Normalize trust_score, grade, verdict, findings_count, and receipt across MCPShield endpoints."""
    receipt = payload.get("receipt") if isinstance(payload.get("receipt"), dict) else None
    report = payload.get("report") if isinstance(payload.get("report"), dict) else None
    teaser = payload.get("live_teaser") if isinstance(payload.get("live_teaser"), dict) else None

    src = report or teaser or payload
    raw_score = src.get("trust_score")
    if raw_score is None:
        raw_score = src.get("score")
    try:
        score = int(round(float(raw_score))) if raw_score is not None else 0
    except (TypeError, ValueError):
        score = 0
    grade = str(src.get("grade") or ("A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D"))
    verdict = str(src.get("verdict") or ("BLOCK" if score < 50 else "REVIEW" if score < 80 else "ALLOW")).upper()

    findings_count = 0
    if isinstance(src.get("findings"), list):
        findings_count = len(src["findings"])
    elif src.get("findings_count") is not None:
        findings_count = int(src.get("findings_count") or 0)
    elif src.get("incidents_count") is not None:
        findings_count = int(src.get("incidents_count") or 0)
    return score, grade, verdict, findings_count, receipt


def _cmd_scan(args: argparse.Namespace, *, opener: Any = None) -> int:
    base_url = (args.base_url or DEFAULT_BASE_URL).rstrip("/")
    api_key = (args.api_key or os.environ.get("MCPSHIELD_API_KEY") or "").strip()
    mode = str(args.mode or "oracle").strip().lower()
    use_preview = bool(args.preview) or (not api_key)

    if mode == "oracle":
        endpoint = "/api/v1/oracle/check"
    elif mode == "mcp-sanitize":
        endpoint = "/api/x402/mcp-sanitize"
    else:
        endpoint = "/api/x402/audit"

    params: dict[str, str] = {"url": args.url.strip()}
    if use_preview:
        params["preview"] = "1"
    query_str = urllib.parse.urlencode(params)
    req_url = f"{base_url}{endpoint}?{query_str}"

    try:
        status, payload = _http_get_json(req_url, api_key=api_key, timeout=float(args.timeout), opener=opener)
    except Exception as exc:
        print(f"MCPShield error: failed to reach {base_url} ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2

    if status in {401, 402, 429}:
        detail = str(payload.get("detail") or payload.get("verification_error") or payload.get("error") or f"HTTP {status}")
        if args.json:
            print(json.dumps({"ok": False, "status": status, "error": detail, "pricing_url": f"{base_url}/pricing"}, indent=2))
        else:
            print(f"MCPShield auth/quota gate (HTTP {status}): {detail}", file=sys.stderr)
            print(_upgrade_banner(base_url, reason="API key required or daily quota reached."), file=sys.stderr)
        return 2

    if status != 200:
        detail = str(payload.get("detail") or payload.get("error") or f"HTTP {status}")
        print(f"MCPShield scan error (HTTP {status}): {detail}", file=sys.stderr)
        return 2

    score, grade, verdict, findings_count, receipt = _extract_metrics(payload)

    # Optional SARIF 2.1.0 export for GitHub Security / Code Scanning
    sarif_written = ""
    if args.sarif:
        sarif_ep = "/api/x402/audit" if mode == "audit" else "/api/x402/mcp-sanitize"
        sarif_params = {"url": args.url.strip(), "format": "sarif"}
        if use_preview:
            sarif_params["preview"] = "1"
        sarif_url = f"{base_url}{sarif_ep}?{urllib.parse.urlencode(sarif_params)}"
        try:
            s_status, s_doc = _http_get_json(sarif_url, api_key=api_key, timeout=float(args.timeout), opener=opener)
            if s_status == 200 and isinstance(s_doc, dict) and s_doc.get("version") == "2.1.0":
                out_path = Path(args.sarif)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(s_doc, indent=2) + "\n", encoding="utf-8")
                sarif_written = str(out_path)
            else:
                print(f"Warning: SARIF export returned HTTP {s_status}; skipping file write.", file=sys.stderr)
        except Exception as exc:
            print(f"Warning: SARIF export failed ({type(exc).__name__}: {exc})", file=sys.stderr)

    passed = (score >= int(args.min_score)) and (verdict != "BLOCK")

    if args.json:
        out_obj = {
            "ok": passed,
            "target_url": args.url.strip(),
            "mode": payload.get("mode") or mode,
            "trust_score": score,
            "grade": grade,
            "verdict": verdict,
            "findings_count": findings_count,
            "min_score": int(args.min_score),
            "sarif_file": sarif_written or None,
            "receipt": receipt,
            "raw": payload,
        }
        print(json.dumps(out_obj, indent=2))
    else:
        badge = "PASS" if passed else "FAIL"
        print(f"MCPShield [{badge}] {args.url.strip()}")
        print(f"  Verdict  : {verdict}  |  Trust Score: {score}/100 (Grade {grade})  |  Threshold: >={args.min_score}")
        print(f"  Findings : {findings_count}  |  Mode: {payload.get('mode') or mode}")
        if receipt and receipt.get("remaining_calls_today") is not None:
            print(
                f"  Quota    : {receipt.get('remaining_calls_today')} remaining today "
                f"(plan: {receipt.get('tier', 'api')}, limit: {receipt.get('daily_limit', '?')}/day)"
            )
        if sarif_written:
            print(f"  SARIF    : {sarif_written}")
        if use_preview:
            print(_upgrade_banner(base_url, reason="Running in Free Preview mode (no MCPSHIELD_API_KEY set)."))

    return 0 if passed else 1


def _cmd_account(args: argparse.Namespace, *, opener: Any = None) -> int:
    base_url = (args.base_url or DEFAULT_BASE_URL).rstrip("/")
    api_key = (args.api_key or os.environ.get("MCPSHIELD_API_KEY") or "").strip()
    if not api_key:
        print("MCPShield error: pass --api-key or set MCPSHIELD_API_KEY.", file=sys.stderr)
        print(_upgrade_banner(base_url), file=sys.stderr)
        return 2

    try:
        status, payload = _http_get_json(
            f"{base_url}/api/v1/billing/account",
            api_key=api_key,
            timeout=float(args.timeout),
            opener=opener,
        )
    except Exception as exc:
        print(f"MCPShield error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if status != 200:
        detail = str(payload.get("detail") or f"HTTP {status}")
        print(f"MCPShield account error (HTTP {status}): {detail}", file=sys.stderr)
        print(_upgrade_banner(base_url), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"MCPShield Account ({payload.get('key_prefix', 'mcps_...')})")
        print(f"  Plan      : {payload.get('tier', 'unknown')} ({payload.get('status', 'unknown')})")
        print(
            f"  Today     : {payload.get('used', 0)} / {payload.get('daily_limit', 0)} used "
            f"({payload.get('remaining', 0)} remaining)"
        )
        print(f"  Total     : {payload.get('total_calls', 0)} lifetime calls")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpshield",
        description="MCPShield CLI — Scan MCP servers & A2A agents for tool-poisoning, SSRF, and schema rug-pulls.",
    )
    parser.add_argument("--version", action="version", version=f"mcpshield {CLI_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a public MCP server or A2A agent URL")
    p_scan.add_argument("url", help="Public https:// URL of the MCP or A2A endpoint to audit")
    p_scan.add_argument("--api-key", default="", help="MCPShield API key (or set MCPSHIELD_API_KEY)")
    p_scan.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"API host (default: {DEFAULT_BASE_URL})")
    p_scan.add_argument(
        "--mode",
        choices=("oracle", "mcp-sanitize", "audit"),
        default="oracle",
        help="Scan mode: oracle (default), mcp-sanitize (tool-poisoning), or audit (7D conformance)",
    )
    p_scan.add_argument("--min-score", type=int, default=75, help="Minimum passing trust score 0-100 (default: 75)")
    p_scan.add_argument("--sarif", default="", help="Write SARIF 2.1.0 report to this file path")
    p_scan.add_argument("--preview", action="store_true", help="Force free preview mode without consuming API quota")
    p_scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_scan.add_argument("--timeout", type=float, default=25.0, help="HTTP request timeout in seconds")

    p_acc = sub.add_parser("account", help="Check API key plan tier and remaining daily quota")
    p_acc.add_argument("--api-key", default="", help="MCPShield API key (or set MCPSHIELD_API_KEY)")
    p_acc.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"API host (default: {DEFAULT_BASE_URL})")
    p_acc.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_acc.add_argument("--timeout", type=float, default=15.0, help="HTTP request timeout in seconds")
    return parser


def run_cli(argv: list[str] | None = None, *, opener: Any = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args, opener=opener)
    if args.command == "account":
        return _cmd_account(args, opener=opener)
    return 2


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
