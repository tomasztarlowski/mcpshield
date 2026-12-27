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
CLI_VERSION = "1.4.15"


def _upgrade_banner(base_url: str, *, reason: str = "") -> str:
    pricing = f"{base_url.rstrip('/')}/pricing"
    lines = []
    if reason:
        lines.append(f"  Note: {reason}")
    lines.append(
        f"  -> Get a FREE API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): {pricing}"
    )
    return "\n".join(lines)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward a bearer credential to a different address.
        return None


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
    open_fn = opener.open if opener is not None else urllib.request.build_opener(_NoRedirect()).open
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


# BEGIN scan contract - also used by the standalone bridge
def _object(value):
    return value if isinstance(value, dict) else {}


def _uint(value, high=100):
    return int(value) if type(value) in (float, int) and 0 <= value <= high and value == int(value) else None


def _label(value, fallback):
    return value if (isinstance(value, str) and 0 < len(value) <= 64
                     and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-/" for c in value)) else fallback


def _complete_envelope(doc):
    return (doc.get("ok", True) is True and not doc.get("error")
            and doc.get("isError", False) is False and not doc.get("payment_required")
            and doc.get("success", True) is True and doc.get("review_complete", True) is True
            and doc.get("execution_status", "completed") in ("completed", "preview")
            and not doc.get("incomplete_modules") and not doc.get("incomplete")
            and ("checks_run" not in doc or bool(_uint(doc["checks_run"], 100000)))
            and ("coverage" not in doc or doc["coverage"] in ("COMPLETE", "OBSERVED"))
            and doc.get("probed", True) is True
            and doc.get("mode", "free_preview") in (
                "free_preview", "paid_oracle_verified", "paid_x402_mcp_sanitizer", "paid_x402_security_audit",
                "paid_x402_tdqs_optimizer", "paid_x402_full_certification")
            and doc.get("status", "completed") in ("completed", "COMPLETED", "ok", "OK"))


def _execution(data):
    status = data.get("execution_status")
    return status if status in ("completed", "preview", "payment_required", "offer_only",
                                "incomplete", "error") else "unknown"


def _settlement(data):
    status = data.get("settlement_status")
    return status if status in ("quota", "verified", "simulation", "none") else "unknown"


def _decision(payload, mode, minimum):
    """Treat the transport result, measured coverage and policy as separate facts."""
    data = _object(payload)
    src = _object(data.get("report", data.get("live_teaser", data)))
    raw = src.get("trust_score", src.get("score"))
    score = _uint(raw)
    verdict = _label(src.get("verdict"), "UNVERIFIED_ENDPOINT")
    coverage = _label(src.get("coverage"), "NO_DATA")
    findings = src.get("findings")
    count = len(findings) if isinstance(findings, list) else (
        _uint(src.get("findings_count", src.get("incidents_count")), 1000000) or 0)
    expected = {"oracle": "ALLOW", "mcp-sanitize": "SAFE", "audit": "PASS_SECURITY_GATE"}.get(mode)
    complete = (_complete_envelope(data) and _complete_envelope(src)
                and coverage == ("OBSERVED" if mode == "audit" else "COMPLETE")
                and score is not None
                and (mode != "mcp-sanitize" or bool(_uint(src.get("tools_scanned"), 100000)))
                and not ("report" in data and "live_teaser" in data)
                and all(_uint(row[k]) == score for row in (src, data) for k in ("trust_score", "score") if k in row)
                and ("verdict" not in data or data["verdict"] == verdict))
    if not complete:
        score = None
        if coverage in ("COMPLETE", "OBSERVED"):
            coverage = "INCOMPLETE"
        if verdict in ("ALLOW", "SAFE", "PASS_SECURITY_GATE", "PASS"):
            verdict = "UNVERIFIED_ENDPOINT"
    grade = "N/A" if score is None else _label(src.get("grade"),
        "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D")
    passed = complete and verdict == expected and _uint(minimum) is not None and score >= minimum
    return dict(passed=bool(passed), score=score, verdict=verdict, grade=grade,
                coverage=coverage, complete=bool(complete), findings_count=count,
                mode=mode, min_score=minimum, measurement_id=os.urandom(16).hex(),
                execution_status=_execution(data), settlement_status=_settlement(data))


def _sarif(decision, version, findings=None):
    """Report one response. Never send another billable request for formatting."""
    results = []
    for finding in findings if isinstance(findings, list) else ():
        text = _object(finding)
        rule = _label(text.get("rule_id") or text.get("rule") or text.get("code"), "MCPSHIELD_FINDING")
        results.append({"ruleId": rule, "level": "warning",
                        "message": {"text": "Check the reported metadata signal: " + rule}})
    if not decision["passed"]:
        results.append({"ruleId": "MCPSHIELD_GATE", "level": "error",
                        "message": {"text": "No approval: " + decision["verdict"] + " / " + decision["coverage"]}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "MCPShield.dev", "version": version}},
        "properties": dict(decision, client_version=version),
        "invocations": [{"executionSuccessful": decision["complete"]}],
        "results": results}]}
# END scan contract


def _cmd_scan(args: argparse.Namespace, *, opener: Any = None) -> int:
    base_url = (args.base_url or DEFAULT_BASE_URL).rstrip("/")
    api_key = (args.api_key or os.environ.get("MCPSHIELD_API_KEY") or "").strip()
    mode = str(args.mode or "oracle").strip().lower()
    if _uint(args.min_score) is None:
        print("Threshold must be an integer from 0 to 100.", file=sys.stderr)
        return 2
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
        status, payload = _http_get_json(req_url, api_key="" if use_preview else api_key, timeout=float(args.timeout), opener=opener)
    except Exception as exc:
        print(f"MCPShield error: failed to reach {base_url} ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2

    if not isinstance(payload, dict):
        print("Invalid scan response.", file=sys.stderr)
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

    result = _decision(payload, mode, args.min_score)
    score, grade, verdict = result["score"], result["grade"], result["verdict"]
    findings_count, passed = result["findings_count"], result["passed"]
    receipt = _object(payload.get("receipt")) or None
    sarif_written = ""
    if args.sarif:
        src = _object(payload.get("report", payload.get("live_teaser", payload)))
        try:
            out_path = Path(args.sarif)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(_sarif(result, CLI_VERSION, src.get("findings")), indent=2) + "\n",
                                encoding="utf-8")
            sarif_written = str(out_path)
        except (OSError, ValueError):
            print("Could not write SARIF. No second request was made.", file=sys.stderr)
            return 2

    if args.json:
        out_obj = {
            **result,
            "client_version": CLI_VERSION,
            "ok": passed,
            "target_url": args.url.strip(),
            "mode": mode,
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
        points = f"{score}/100" if score is not None else "N/A"
        print(f"  Verdict  : {verdict}  |  Trust Score: {points} (Grade {grade})  |  Threshold: >={args.min_score}")
        print("  Coverage:", result["coverage"], "| Measurement:", result["measurement_id"])
        print(f"  Findings : {findings_count}  |  Mode: {payload.get('mode') or mode}")
        if receipt and receipt.get("remaining_calls_today") is not None:
            prefix = "up to " if receipt.get("remaining_scope") == "key_upper_bound" else ""
            print(
                f"  Quota    : {prefix}{receipt.get('remaining_calls_today')} remaining today "
                f"(plan: {receipt.get('tier', 'api')}, limit: {receipt.get('daily_limit', '?')}/day)"
            )
        if sarif_written:
            print(f"  SARIF    : {sarif_written}")
        if mode == "oracle" and use_preview and score is None:
            print("Preview uses history only. Use --mode mcp-sanitize for public definitions or an API key for Oracle.")
        if use_preview:
            print(_upgrade_banner(base_url, reason="Running in Free Preview mode."))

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
            f"({'up to ' if payload.get('remaining_scope') == 'key_upper_bound' else ''}"
            f"{payload.get('remaining', 0)} remaining)"
        )
        print(f"  Total     : {payload.get('total_calls', 0)} lifetime calls")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpshield",
        description="MCPShield CLI - Inspect metadata, conformance and observed changes for MCP and A2A endpoints.",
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
