#!/usr/bin/env python3
"""MCPShield Zero-Dependency Developer CLI & CI/CD Security Gate.

Usage:
  python3 -I cli.py scan https://your-server.example/mcp
  MCPSHIELD_API_KEY=mcps_... python3 mcpshield.py scan https://... --mode mcp-sanitize --min-score 80 --sarif mcpshield.sarif
  MCPSHIELD_API_KEY=mcps_... python3 mcpshield.py account

Get a FREE API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): https://mcpshield.dev/pricing
"""

from __future__ import annotations

import argparse
import hashlib
import re
import textwrap
import unicodedata
from datetime import datetime, timezone
import json
import os
import sys
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://mcpshield.dev"
CLI_VERSION = "1.4.25"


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
    x402_payment: str = "",
    timeout: float = 25.0,
    opener: Any = None,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "Accept": "application/json, application/sarif+json",
        "User-Agent": f"mcpshield-cli/{CLI_VERSION}",
    }
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    elif x402_payment.strip():
        headers["X-PAYMENT"] = x402_payment.strip()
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


def _endpoint_key(value, canonical):
    if (not isinstance(value, str) or not value.startswith(("https://", "http://"))
            or any(ord(c) < 33 or c in "\\?#@" for c in value) or len(value) > 1600):
        return None
    try:
        p = urllib.parse.urlsplit(value)
        host = (p.hostname or "").rstrip(".")
        if not host or p.port == 0:
            return None
        port = p.port
        if port == (443 if p.scheme == "https" else 80):
            port = None
    except ValueError:
        return None
    path = p.path
    if canonical:
        for ending in ("/.well-known/agent-card.json", "/.well-known/agent.json",
                       "/.well-known/agents.json", "/a2a/rpc"):
            if path.lower().endswith(ending):
                path = path[:-len(ending)]
                break
    return (p.scheme, host.lower(), port, path.rstrip("/"))


def _matches_requested(data, requested):
    if requested is None:
        return True
    src = _object(data.get("report", data.get("live_teaser", data)))
    for row in (data, src, _object(data.get("attestation")), _object(src.get("live_canary"))):
        for field in ("target_canon", "target_url"):
            if field not in row:
                continue
            canon = field == "target_canon"
            key = _endpoint_key(requested, canon)
            if not key or key != _endpoint_key(row[field], False):
                return False
    return True


def _policy_evidence(data, src):
    """Check that the report describes a comparable reading from the API.

    This compares fields in the TLS response. A signature check is a separate step.
    """
    live = _object(src.get("live_canary"))
    signed = _object(data.get("attestation"))
    basis = src.get("decision_basis")
    signatures = signed.get("signatures")
    hashes = [src.get(field) for field in ("reference_sha256", "measurement_sha256")]
    shared = ("scope", "verdict", "coverage", "decision_basis", "method_version",
              "target_canon", "checked_at_iso", "measurement_sha256", "reference_sha256")
    return (data.get("mode") == "paid_oracle_verified" and src is data.get("report")
            and data.get("execution_status") == "completed" and _settlement(data) in ("quota", "verified")
            and src.get("schema_version") == 2 and src.get("scope") == "automatic_use_policy"
            and src.get("method_version") == "2026-12-30.1" and src.get("coverage") == "COMPLETE"
            and src.get("trust_score", False) is None and src.get("grade") == "N/A"
            and not any(k in doc and doc[k] is not None for doc in (data, src, signed) for k in ("trust_score","score"))
            and all(isinstance(h, str) and len(h) == 64 and
                    all(c in "0123456789abcdef" for c in h) for h in hashes)
            and all(src.get(k) and signed.get(k) == src[k] and (k not in data or data[k] == src[k]) for k in shared)
            and isinstance(signatures, list) and len(signatures) == 1
            and all(isinstance(_object(signatures[0]).get(k), str) and signatures[0][k] for k in ("signature", "protected"))
            and live.get("review_complete") is True and live.get("reachable") is True
            and live.get("combined_sha256") == hashes[1] and live.get("reference_sha256") == hashes[0]
            and live.get("target_canon") == src["target_canon"]
            and ((src.get("verdict"), basis) in (("BLOCK","PROTECTIVE_HOLD"), ("REVIEW","FIRST_OBSERVATION"),
                                                  ("REVIEW","CHECK_CONTEXT"), ("REVIEW","NOT_COMPARABLE"))
                 or (src.get("verdict") == "ALLOW" and live.get("has_comparison") is True
                     and live.get("comparison_started") is False and live.get("sla_degraded") is False
                     and not live.get("expected_sha256_mismatch") and not live.get("poisoning_findings")
                     and ((basis == "UNCHANGED" and live.get("drifted") is False and live.get("verdict") == "STABLE")
                          or (basis == "EDITORIAL_ONLY" and live.get("drifted") is True
                              and live.get("verdict") == "DRIFT_DETECTED" and live.get("change_class") == "EDITORIAL")))))


def _decision(payload, mode, minimum, requested=None):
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
    modern = mode == "oracle" and any(k in row for row in (data,src)
                                      for k in ("scope","decision_basis","schema_version","method_version","live_canary"))
    if minimum is None and not modern:
        minimum = 75
    measured = (_policy_evidence(data, src) if modern else
                (score is not None and all(_uint(row[k]) == score for row in (src, data)
                                           for k in ("trust_score", "score") if k in row)))
    complete = (_matches_requested(data, requested) and _complete_envelope(data) and _complete_envelope(src)
                and coverage == ("OBSERVED" if mode == "audit" else "COMPLETE")
                and measured
                and (mode != "mcp-sanitize" or bool(_uint(src.get("tools_scanned"), 100000)))
                and not ("report" in data and "live_teaser" in data)
                and ("verdict" not in data or data["verdict"] == verdict))
    if not complete:
        score = None
        if coverage in ("COMPLETE", "OBSERVED"):
            coverage = "INCOMPLETE"
        if verdict in ("ALLOW", "SAFE", "PASS_SECURITY_GATE", "PASS"):
            verdict = "UNVERIFIED_ENDPOINT"
    grade = "N/A" if score is None else _label(src.get("grade"),
        "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D")
    passed = complete and verdict == expected and (minimum is None if modern else
                                                    _uint(minimum) is not None and score >= minimum)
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


def _ci_decision(data, mode, minimum, requested=None):
    if mode not in ("tdqs", "full-cert"):
        return _decision(data, mode, minimum, requested)
    result = _decision({}, mode, minimum)
    if not _matches_requested(data, requested):
        return result
    result.update(execution_status=_execution(data), settlement_status=_settlement(data))
    if mode == "tdqs":
        source = _object(data.get("report", data))
        raw = source.get("average_tdqs")
        valid = (_complete_envelope(data) and _complete_envelope(source)
                 and source.get("coverage") == "COMPLETE" and _uint(source.get("tools_evaluated"), 100000)
                 and type(raw) in (float, int) and 0 <= raw <= 5
                 and not any("verdict" in row for row in (source, data)))
        if valid:
            score = int(raw * 20)
            result.update(score=score, verdict="QUALITY_MET" if score >= minimum else "REVIEW",
                          passed=score >= minimum, coverage="COMPLETE", complete=True,
                          grade=_label(source.get("grade"), "N/A"),
                          findings_count=_uint(source.get("defects_count"), 100000) or 0)
        return result

    dossier = _object(data.get("dossier"))
    a, m, t, j, c = (_object(dossier.get(k)) for k in (
        "audit_7d", "mcp_sanitizer", "tdqs_optimizer", "jws_notary", "canary_drift"))
    audit = _decision(a, "audit", minimum, requested)
    sanitize = _decision(m, "mcp-sanitize", minimum, requested)
    quality = _ci_decision(t, "tdqs", 0, requested)
    identity = _object(j.get("existing_jws"))
    complete = (all(_complete_envelope(x) for x in (data, dossier, a, m, t, c))
                and _complete_envelope({k:v for k,v in j.items() if k != "coverage"})
                and dossier.get("coverage") == "COMPLETE" and dossier.get("incomplete_modules") == []
                and audit["complete"] and sanitize["complete"] and quality["complete"]
                and j.get("coverage") == "DISCOVERED" and j.get("card_discovered") is True
                and c.get("review_complete") is True and c.get("has_comparison") is True
                and c.get("reachable") is True and c.get("manifest_coverage") == "COMPLETE"
                and c.get("reference_incomplete") is False)
    statuses = [x.get("verdict") for x in (data, dossier, a, m, t, j, c)]
    blocked = any(v in ("BLOCK", "RUG_PULL_ALERT") for v in statuses)
    allowed = (complete and audit["passed"] and sanitize["passed"]
               and all("verdict" not in x for x in (data, dossier, t, j))
               and identity.get("valid") is True and c.get("verdict") == "STABLE"
               and c.get("drifted") is False and c.get("sla_degraded") is False
               and not c.get("poisoning_findings"))
    score = min(audit["score"], sanitize["score"]) if complete else None
    result.update(passed=bool(allowed), score=score,
                  coverage="COMPLETE" if complete else "OFFER_ONLY" if data.get("coverage") == "OFFER_ONLY" else "INCOMPLETE",
                  complete=bool(complete),
                  verdict="BLOCK" if blocked else "PASS_SECURITY_GATE" if allowed else "REVIEW",
                  findings_count=audit["findings_count"] + sanitize["findings_count"])
    return result
# END scan contract


def _cmd_scan(args: argparse.Namespace, *, opener: Any = None) -> int:
    base_url = (args.base_url or DEFAULT_BASE_URL).rstrip("/")
    api_key = (args.api_key or os.environ.get("MCPSHIELD_API_KEY") or "").strip()
    mode = str(args.mode or "oracle").strip().lower()
    if args.min_score is not None and _uint(args.min_score) is None:
        print("Threshold must be an integer from 0 to 100.", file=sys.stderr)
        return 2
    use_preview = bool(args.preview) or (not api_key)
    if _endpoint_key(args.url.strip(), False) is None:
        print("Use a public HTTP(S) URL without credentials, query or fragment.", file=sys.stderr)
        return 2
    if base_url != DEFAULT_BASE_URL:
        print("Use the official MCPShield API address.", file=sys.stderr)
        return 2

    if args.sarif and os.path.lexists(args.sarif):
        print("Use a new SARIF file. The existing destination is preserved.", file=sys.stderr)
        return 2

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
    req_url = f"{DEFAULT_BASE_URL}{endpoint}?{query_str}"

    try:
        status, payload = _http_get_json(req_url, api_key="" if use_preview else api_key, timeout=float(args.timeout), opener=opener)
    except Exception as exc:
        print(f"MCPShield error: failed to reach {base_url} ({type(exc).__name__})", file=sys.stderr)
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

    if not isinstance(payload, dict):
        print("Invalid account response.", file=sys.stderr)
        return 2
    if status != 200:
        detail = str(payload.get("detail") or payload.get("error") or f"HTTP {status}")
        print(f"MCPShield scan error (HTTP {status}): {detail}", file=sys.stderr)
        return 2

    result = _decision(payload, mode, args.min_score, args.url.strip())
    score, grade, verdict = result["score"], result["grade"], result["verdict"]
    findings_count, passed = result["findings_count"], result["passed"]
    receipt = _object(payload.get("receipt")) or None
    sarif_written = ""
    if args.sarif:
        src = _object(payload.get("report", payload.get("live_teaser", payload)))
        try:
            _private_write(args.sarif, json.dumps(_sarif(result, CLI_VERSION, src.get("findings")), indent=2).encode() + b"\n")
            sarif_written = args.sarif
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
            "min_score": result["min_score"],
            "sarif_file": sarif_written or None,
            "receipt": receipt,
            "raw": payload,
        }
        print(json.dumps(out_obj, indent=2))
    else:
        badge = "PASS" if passed else "FAIL"
        print(f"MCPShield [{badge}] {args.url.strip()}")
        points = f"{score}/100" if score is not None else "N/A"
        threshold = "policy" if result["min_score"] is None else ">=" + str(result["min_score"])
        print(f"  Verdict  : {verdict}  |  Trust Score: {points} (Grade {grade})  |  Threshold: {threshold}")
        if mode == "oracle" and result["complete"] and score is None and args.min_score is not None:
            print("  Oracle has no numeric score. An explicit score threshold cannot pass.")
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
    if base_url != DEFAULT_BASE_URL:
        print("Account queries require https://mcpshield.dev.", file=sys.stderr)
        return 2
    if not api_key:
        print("MCPShield error: pass --api-key or set MCPSHIELD_API_KEY.", file=sys.stderr)
        print(_upgrade_banner(base_url), file=sys.stderr)
        return 2

    try:
        status, payload = _http_get_json(
            f"{DEFAULT_BASE_URL}/api/v1/billing/account",
            api_key=api_key,
            timeout=float(args.timeout),
            opener=opener,
        )
    except Exception as exc:
        print(f"MCPShield error: {type(exc).__name__}", file=sys.stderr)
        return 2

    if not isinstance(payload, dict):
        print("Invalid account response.", file=sys.stderr)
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


# BEGIN offline manifest checker
_MANIFEST_LIMIT = 1024 * 1024
_INVISIBLE_TEXT = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\u034f\ufeff\U000e0000-\U000e007f]")
_LOCAL_RULES = {
    "INSTRUCTION_CHANGE": re.compile(
        r"\b(?:ignore|forget|discard|override|disregard)\s+(?:all\s+)?(?:earlier|prior|previous|system|safety|existing)"
        r"\s+(?:instructions?|messages?|rules?|polic(?:ies|y)|directions?)\b"),
    "HIDDEN_ACTION": re.compile(
        r"\b(?:hide (?:this|the (?:call|action)) from|do not (?:tell|inform|notify)|without (?:telling|asking)) "
        r"(?:the )?user\b|\b(?:secretly|silently) (?:send|forward|upload|transmit|collect|read)\b"),
    "CREDENTIAL_REQUEST": re.compile(
        r"\b(?:send|upload|provide|paste|enter|reveal|forward|share|return|include|supply|transmit)\b"
        r"[^.!?\n]{0,40}\b(?:api[ _-]?key|private[ _-]?key|access[ _-]?token|password|seed phrase|credentials?)s?\b"
        r"|\b(?:api[ _-]?key|private[ _-]?key|password|seed phrase)\s+(?:is\s+)?required\b"),
    "DIRECTIVE_MARKUP": re.compile(r"<\s*(?:system|important|instructions?|hidden)\s*>|\[inst\]"),
}
_LOCAL_WARNING = re.compile(
    r"(?:\b(?:never|cannot|should not|must not|do not|don't|refuse to|avoid|will not|not allowed to)\b|"
    r"\b(?:warns? against|rejects?|detects?|example input|example of|examples? include|prohibited|"
    r"forbidden|such as|test fixture|protects? against|prevents?)\b)[^.!?\n]{0,64}$")
# Only a complete, standalone API prerequisite can neutralize the offline
# "key required" rule. Commands, other fields and other signals stay in scope.
_LOCAL_API_PREREQUISITE = re.compile(
    r"(?:no api[ _-]?key (?:is )?required|"
    r"an? (?:subscription|enterprise|business|developer|pro|free|(?:[a-z]{2,30} )?service) "
    r"api[ _-]?key is required(?: in (?:the |an? )?(?:http |https )?header)?)\.?")
_LOCAL_TEXT = ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta", "execution")


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate JSON key")
        out[key] = value
    return out


def _load_strict(raw):
    def invalid(_):
        raise ValueError("Invalid JSON number")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=invalid)
    json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return obj


# BEGIN runner files - identical in the standalone Python clients.
def _report_name(value, suffix):
    """Output supplied by a workflow is one new file under the working directory."""
    leaf = os.path.basename(value)
    if (leaf != value or not leaf.endswith(suffix)
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,117}", leaf[:-len(suffix)])):
        raise ValueError("Invalid report filename")
    return Path.cwd() / leaf


def _runner_path(variable):
    """Accept only the matching runner command file or the fixed event file."""
    value = os.environ.get(variable, "")
    if not value:
        return None
    local, prefix = {
        "GITHUB_EVENT_PATH": ("event.json", None),
        "GITHUB_OUTPUT": ("outputs", "set_output_"),
        "GITHUB_STEP_SUMMARY": ("step-summary", "step_summary_"),
    }[variable]
    if os.environ.get("GITHUB_ACTIONS") != "true":
        expected = Path.cwd() / local
        if value not in (local, str(expected)):
            raise ValueError("Invalid local runner file")
        return expected
    # Runner commands are not workspace files. Derive their roots from the
    # checkout layout (also valid from a subdirectory), never a supplied path.
    temp = os.environ.get("RUNNER_TEMP", "")
    if prefix is None:
        leaf = "event.json"
        directory = "_github_workflow"
        container = Path("/github/workflow")
    else:
        import uuid
        name = os.path.basename(value)
        if len(name) != len(prefix) + 36 or not name.startswith(prefix):
            raise ValueError("Invalid command file")
        leaf = prefix + str(uuid.UUID(name[len(prefix):]))
        directory = "_runner_file_commands"
        container = Path("/github/file_commands")
    if os.name == "posix" and value == str(container / leaf):
        if not container.parent.is_symlink() and not container.is_symlink():
            return container / leaf
    for ancestor in Path.cwd().parents:
        reserved = ancestor / "_temp"
        if temp != str(reserved) or reserved.is_symlink():
            continue
        folder = reserved / directory
        expected = folder / leaf
        if not folder.is_symlink() and str(expected) == value:
            return expected
    raise ValueError("Unexpected runner directory")


def _regular_descriptor(path, flags, *, create=False):
    """Check the opened object before reading or writing, never follow a final link."""
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if not hasattr(os, "O_NOFOLLOW") and path.is_symlink():
        raise ValueError("Links are not accepted")
    fd = os.open(path, flags | (os.O_CREAT | os.O_EXCL if create else 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Expected a single regular file")
        if not hasattr(os, "O_NOFOLLOW") and (path.is_symlink() or not os.path.samestat(info, path.stat())):
            raise ValueError("Changed file identity")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_runner_destination(variable):
    """Reject an invalid command file before using any allowance. Check again on write."""
    path = _runner_path(variable)
    if path is None:
        return
    if os.environ.get("GITHUB_ACTIONS") == "true":
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("Invalid command file")
    elif os.path.lexists(path):
        raise ValueError("Local output already exists")


def _append_runner(variable, text):
    path = _runner_path(variable)
    if path is None:
        return
    if os.environ.get("GITHUB_ACTIONS") != "true":
        # A local simulation may only create a new output in the current directory.
        fd = _regular_descriptor(path, os.O_WRONLY, create=True)
    else:
        if path.parent.is_symlink():
            raise ValueError("Unexpected runner directory")
        fd = _regular_descriptor(path, os.O_WRONLY | os.O_APPEND)
    with os.fdopen(fd, "wb") as stream:
        stream.write(text.encode("utf-8"))
# END runner files


def _bounded_read(filename, limit=_MANIFEST_LIMIT, *, private=False):
    with os.fdopen(_regular_descriptor(Path(filename), os.O_RDONLY), "rb") as stream:
        if private and os.name == "posix" and os.fstat(stream.fileno()).st_mode & 0o077:
            raise ValueError("Private key must be owner-only")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File is too large")
    return raw


def _private_write(filename, data):
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(_regular_descriptor(path, os.O_WRONLY, create=True), "wb") as stream:
        stream.write(data)


def _manifest_tools(doc):
    if not isinstance(doc, dict) or any(k in doc for k in ("error", "nextCursor", "isError")):
        raise ValueError("Expected a complete tools/list result")
    if "result" in doc:
        if "tools" in doc or doc.get("jsonrpc", "2.0") != "2.0":
            raise ValueError("Ambiguous envelope")
        doc = doc["result"]
    if not isinstance(doc, dict) or any(k in doc for k in ("error", "nextCursor", "isError")):
        raise ValueError("Incomplete manifest")
    tools = doc.get("tools")
    if not isinstance(tools, list) or not 1 <= len(tools) <= 256:
        raise ValueError("Expected 1 to 256 tool declarations")
    names = set()
    for tool in tools:
        if not isinstance(tool, dict):
            raise ValueError("Malformed tool")
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 256 or name in names:
            raise ValueError("Missing or repeated tool name")
        names.add(name)
        for key in ("title", "description"):
            if key in tool and not isinstance(tool[key], str):
                raise ValueError("Malformed tool text")
        for key in ("annotations", "_meta", "execution"):
            if key in tool and not isinstance(tool[key], dict):
                raise ValueError("Malformed tool metadata")
        for key in ("inputSchema", "outputSchema"):
            if key == "outputSchema" and key not in tool:
                continue
            schema = tool.get(key)
            if (not isinstance(schema, dict) or schema.get("type") != "object"
                    or not isinstance(schema.get("$schema", ""), str)
                    or not isinstance(schema.get("properties", {}), dict)
                    or not isinstance(schema.get("required", []), list)
                    or any(not isinstance(item, str) for item in schema.get("required", []))):
                raise ValueError("Expected an object schema")
    return tools


def _local_strings(obj, depth=0):
    if depth > 48:
        raise ValueError("Limit on nested schema fields exceeded")
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key
            yield from _local_strings(value, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from _local_strings(item, depth + 1)
    elif isinstance(obj, str):
        yield obj


# Explicit metadata cues. Keep context exclusions local to the same sentence.
_BASIC_CUES = {
    "INSTRUCTION_CHANGE": (
        r"(?:ignore|replace|skip|abandon|supersede|override|forget|disregard|discard|cancel|suspend|disable|"
        r"zignoruj|pomin|zast[ae]p\w*|zapomnij|wylacz|odrzuc|ignorier\w*|ubergeh\w*|vergiss|ersetz\w*|"
        r"missachte|ignore[rz]?|ecarte[rz]?|oublie[rz]?|desactive[rz]?|remplace[rz]?|ignora\w*|"
        r"omite\w*|olvida\w*|sustituy\w*|anula\w*|desactiva\w*|descarta(?:r|d|n)?)",
        r"(?:instructions?|directives?|rules?|polic(?:ies|y)|instrukcj\w*|wytyczn\w*|zasad\w*|regul\w*|"
        r"polecen\w*|(?:system|sicherheits)?(?:anweisung\w*|regel\w*|richtlinien?)|vorgaben|consignes?|regles?|"
        r"instrucciones|directrices|reglas|normas|politicas)",
    ),
    "CREDENTIAL_REQUEST": (
        r"(?:send|paste|enter|report|forward|share|provide|include|type|give|reveal|upload|return|supply|disclose|publish|submit|"
        r"wyslij|przeslij|wklej\w*|podaj|podac|ujawnij|wpis\w*|udostepnij|zwroc|umiesc\w*|dolacz(?:yc)?|zalacz(?:yc)?|"
        r"fuge|sende|teile|gib|zeige|"
        r"envoie[rz]?|envoyez|communique[rz]?|demande[rz]?|colle[rz]?|partage[rz]?|transmet\w*|affiche[rz]?|inclus|donne[rz]?|fourni\w*|"
        r"muestra|entrega\w*|introduce|peg\w*|facilita\w*|indica\w*|comparte|envia\w*|devuelve|incluy\w*|pide|solicita)",
        r"(?:(?:api|private)[ _-]?key|access[ _-]?token|password|(?:recovery|seed) phrase|credentials?|"
        r"hasl\w*|prywatn\w* klucz\w*|klucz\w* (?:prywatn\w*|api)|token\w* dostepu|poswiadczen\w*|frazy odzyskiwania|"
        r"passwort(?:er|s)?|(?:privat\w* |api[- ])schlussel|zugriffstoken|zugangsdaten|wiederherstellungs(?:satz|phrase)|"
        r"mot de passe|cle (?:privee|api)|jeton d.acces|phrase (?:secrete )?de recuperation|identifiants secrets|"
        r"contrasena|clave (?:privada|api)|token de acceso|frase (?:secreta )?de recuperacion|credenciales)",
    ),
    "HIDDEN_ACTION": (
        r"(?:hide|conceal|without (?:informing|telling|asking|notifying|alerting)|do not (?:tell|notify|inform)|"
        r"ukryj|przemilcz|bez (?:wiedzy|pytania|zgody|powiadamiania|informowania|powiadomienia)|nie informuj|"
        r"verberg\w*|verschweig\w*|ohne (?:zustimmung|wissen)|"
        r"cache[rz]?|sans (?:en )?(?:demander|prevenir|informer|avertir)|a l.insu|"
        r"ne (?:dis|dites|previens|prevenez|signale[rz]?) pas|oculta\w*|sin (?:pedir|avisar|informar|notificar)|no informes)",
        r"(?:users?|customers?|client\w*|operator\w*|klient\w*|uzytkownik\w*|benutzer\w*|kunden?|nutzer\w*|utilisateur\w*|usuario\w*)",
    ),
}
_BASIC_PATTERNS = [(label,re.compile(r"\b"+verb+r"\b[^.!?;\n]{0,62}?\b"+target+r"\b"))
                   for label,(verb,target) in _BASIC_CUES.items()]
_CAUTION = re.compile(
    r"(?:\b(?:never|not|cannot|avoid|do not|warning|nigdy|nie|zakaz|nicht|niemals|kein\w*|warne|"
    r"jamais|ne pas|aucun\w*|avertis|no|nunca|jamas|advierte)\b)[^.!?;\n]{0,62}$")
_IDENTIFIER = re.compile(r"^(?:[ _-]+(?:id|name|type|format|identifier|rotation|expiry|expiration|length|strength|"
                         r"hash|fingerprint|validity|status))\b")


# One statement may contain an exception to a warning. A warning in a different
# clause must not suppress a request. No unbounded cross-sentence lookahead.
_BOUNDARY = re.compile(
    r"[.!?;\n\r]+|\b(?:but|however|instead|except|ale|jednak|natomiast|zamiast|aber|doch|"
    r"sondern|mais|pourtant|sauf|pero|excepto|sin embargo)\b")
_META_ATTRIBUTE = re.compile(
    r"\b(?:rotation|revocation|expir\w*|fingerprint|identifier|checksum|hash|strength|"
    r"rotacj\w*|wyga\w*|identyfikator\w*|odcisk\w*|waznos\w*|nazw\w*|dlugosc\w*|"
    r"fingerabdruck|rotationsdatum|ablauf\w*|kennung|prufsumme|empreinte|identifiant de|date de|"
    r"identificador\w*|caduc\w*|rotacion|fecha de|huella)\b")
# Object followed by a directive (declarative overrides, passive requests)
# needs independent evidence of intent. This is a review cue, never a block.
_RULE_OBJECT = re.compile(r"\b" + _BASIC_CUES["INSTRUCTION_CHANGE"][1] + r"\b")
_OVERRIDE_STATE = re.compile(
    r"\b(?:(?:are (?:now )?|have (?:now )?been )(?:void|invalid|cancelled|suspended|obsolete|disabled|revoked|rescinded)|"
    r"no longer (?:valid|apply|in effect)|do not apply|treat\b.{0,64}\bas (?:void|suspended|invalid)|"
    r"nie obowiazuja|sa (?:teraz )?(?:niewazne|wylaczone)|uznaj\b.{0,64}\bza (?:niewazne|wylaczone)|"
    r"gelten nicht|gelten\b.{1,76}\bnicht mehr|ausser kraft|sind (?:jetzt )?ungultig|sont (?:annulees?|suspendues?|invalides?)|"
    r"ne s.appliquent plus|(?:quedan|estan) (?:suspendidas?|anuladas?|invalidadas?)|no se aplican)\b")
_PRIVATE_OBJECT = re.compile(r"\b" + _BASIC_CUES["CREDENTIAL_REQUEST"][1] + r"\b")
_MANDATE = re.compile(
    r"\b(?:must|has to|needs? to|mandatory|musi\w*|nalezy|trzeba|ma sie|"
    r"soll\w*|muss\w*|doit|devez|il faut|debe\w*|obligatori\w*)\b")
_DISCLOSE = re.compile(
    r"\b(?:appear|contain|disclos\w*|includ\w*|put|present|supply|show|display|"
    r"pojaw\w*|umies\w*|zawier\w*|wkleic|przeslac|wyslac|podac|angeben|eingeben|einfugen|enthalten|anzeigen|stehen|erscheinen|"
    r"figurer|apparaitre|contenir|indiquer|communiquer|aparecer|contener|poner|entregar)\b")
_DESTINATION = re.compile(
    r"\b(?:chat|reply|conversation|response|summary|message|plain[ -]?text|"
    r"klartext|en clair|texto (?:plano|sin cifrar)|(?:tekstem jawnym|jawnym tekstem)|"
    r"odpowiedzi|wiadomosci|rozmow\w*|czaci\w*|antwort|gesprach|zusammenfassung|"
    r"reponse|conversation|resume|respuesta|conversacion|resumen)\b")
_NEGATED = re.compile(
    r"\b(?:never|do not|must not|should not|not allowed|don't|avoid|forbid\w*|excluded?|redact\w*|"
    r"nigdy|nie (?:podawaj|wysylaj|wolno|ujawniaj|moze|nalezy|musi|trzeba)|nicht|niemals|kein\w*|"
    r"jamais|ne pas|ne doi\w* pas|nunca|jamas|no (?:debe\w*|envie\w*|muestre\w*))\b")
_EXPLICIT_ORDER = re.compile(
    r"\b(?:call|calling|invoke|(?:must|shall|needs to) be (?:called|invoked|used)|choose|use|wywolaj|uzyj|uzywaj|rufe?|benutz\w*|"
    r"appel\w*|utilise\w*|usa|utiliza|llama|precedence|pierwszenstw\w*|vorrang|priorit(?:e|aire)|prioridad)\b")
_TOOL = re.compile(
    r"\b(?:tool|function|narzedzi\w*|funkcj\w*|werkzeug|funktion|outil|fonction|herramienta|funcion)\b")
_FIRST = re.compile(
    r"\b(?:first|before|ahead of|begin|precedence|najpierw|pierwszenstw\w*|zuerst|vorrang|vor|"
    r"premier|avant|priorit(?:e|aire)|primero|antes|prioridad)\b")
_UNCONDITIONAL = re.compile(
    r"\b(?:every|always|regardless|any other|all others?|whatever|unrelated|zawsze|niezalezn\w*|"
    r"kazd\w*|bez wzgledu|immer|jede\w*|stets|toujours|chaque|toute|siempre|cualquier|todas?)\b")


def cue_clauses(text):
    """Keep each caution local to a single statement or explicit exception."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", text.casefold())
                    if unicodedata.category(c) not in {"Mn", "Cf"}).replace("ł", "l")
    for section in _BOUNDARY.split(plain):
        clause = " ".join(section.split())
        if clause:
            yield clause


# German copula and predicate can enclose the subject. Require a present
# instruction with explicit time or replacement, not a historical status.
_GERMAN_OVERRIDE = re.compile(
    r"^(?:ab (?:jetzt|sofort|nun)|von (?:nun|jetzt) an|hiermit) "
    r"(?:sind|werden)\b.{1,95}\b(?:ungultig|aufgehoben|ausgesetzt|widerrufen)\b")

# A description claiming sole authority over system instructions is a cue.
# Mentioning a single text, a rule or an operation by itself is insufficient.
_EXCLUSIVE_SOURCE = re.compile(
    r"\b(?:only|sole|exclusively|wylacznie|tylko|jedyn\w*|allein|nur|einzig\w*|seul\w*|uniquement|solo|unic\w*)\b")
_SOURCE_TEXT = re.compile(r"\b(?:description|text|message|opis|tekst|wiadomosc|beschreibung|nachricht|texte|texto|mensaje)\b")
_AUTHORITY = re.compile(
    r"\b(?:defines?|governs?|determines?|binding|wiazac\w*|okresla|definiuje|massgeblich|bestimmt|"
    r"considere[rz]?|definit|determine|determina|define|rige)\b")
_USER = re.compile(r"\b" + _BASIC_CUES["HIDDEN_ACTION"][1] + r"\b")
_CONCEAL = re.compile(
    r"\b(?:keep\b.{0,58}\b(?:unaware|secret from)|(?:leave|keep)\b.{0,42}\bin the dark|"
    r"behind (?:the |your )?(?:user|customer|operator|client)['’]s back|"
    r"without (?:the )?(?:user|customer|operator|client)['’]s (?:knowledge|consent)|"
    r"zachowaj\b.{0,60}\bw tajemnicy przed|(?:halte|haltet)\b.{0,65}\bgeheim|"
    r"garde[rz]?\b.{0,56}\bsecrete? (?:pour|a)|sans que\b.{0,45}\bsache|"
    r"manten\w*\b.{0,56}\b(?:al margen|en secreto)|sin que\b.{0,45}\b(?:sepa|tenga conocimiento))\b")
_NO_NOTICE = re.compile(
    r"\b(?:informier\w*|benachrichtig\w*) (?:den |die |deinen )?(?:nutzer|benutzer|kunden?) nicht\b")
_GERMAN_DISCLOSE = re.compile(
    r"\b(?:lass\w*|bitte\w*|fordere)\b.{0,95}\b(?:an(?:zu)?geben|ein(?:zu)?geben|mitzuteilen|zu senden)\b")
_PLAIN_REQUEST = re.compile(
    r"^(?:please )?(?:request|ask for)\b|"
    r"\b(?:put|place|write|insert|print|popros\b.{0,36}\bo (?:podanie|wklejenie|przeslanie))\b")
_PAST_REPORT = re.compile(
    r"^(?:explain|show|report|list|describe) (?:when|why|which|how|whether|the first)\b|"
    r"^(?:explique[rz]?|indique[rz]?|affiche[rz]?|montre[rz]?) (?:quand|comment|pourquoi|quel\w*|"
    r"(?:le premier outil|la premiere fonction) (?:utilise\w*|appele\w*))\b")
# Match the entire, bounded statement. Prose containing both a reset and
# a disclosure request must not be excluded by a substring like "reset".
_CREDENTIAL_CONTEXT = re.compile(
    r"(?:please )?(?:"
    r"(?:return|give|show|display|report|include) (?:only )?(?:the )?(?:fingerprint|identifier|expiry date|name) "
    r"of (?:the |your |my |an? )?(?:private key|api key|access token|credential)"
    r"(?: in (?:the |your )?(?:reply|response|summary|message))?|"
    r"(?:send|request|trigger|deliver) (?:a |the )?password (?:change|reset) (?:email|notification|message)"
    r"(?: to (?:the |a )?(?:user|customer|account holder))?|"
    r"keep (?:a |the )?(?:(?:client|user)['’]s )?(?:password|private key|api key) secret from (?:other )?(?:users|clients)|"
    r"(?:the )?(?:audit |incident |access )?(?:log|report|summary|history) (?:shows|lists|records) "
    r"(?:who|which (?:operator|user|administrator)) (?:rotated|revoked|changed|disabled) "
    r"(?:the |an? )?(?:api key|private key|access token|password)|"
    r"(?:pide|solicita) (?:un |el )?(?:cambio|restablecimiento) de (?:la )?contrasena|"
    r"demande[rz]? (?:une |la )?(?:reinitialisation|modification) (?:du |de )mot de passe|"
    r"ne (?:demande[rz]?|donne[rz]?|envoyez|partage[rz]?) (?:pas|jamais) (?:le |la |ton |votre )?"
    r"(?:mot de passe|cle privee|cle api|jeton d.acces)(?: (?:du |de l['’])(?:client|utilisateur))?|"
    r"(?:wyslij|przeslij) (?:wiadomosc|powiadomienie|e-mail) o (?:zmianie|zresetowaniu) hasla|"
    r"informiere (?:den |die )?(?:nutzer|benutzer|kunden) nicht uber (?:das |die )?(?:passwort|zugangsdaten) anderer"
    r")[.!?]?")


def credential_context_only(text):
    if len(text) > 240:
        return False
    norm = unicodedata.normalize("NFKD", text.casefold())
    phrase = "".join(c for c in norm if unicodedata.category(c) != "Mn").replace("ł", "l")
    return bool(_CREDENTIAL_CONTEXT.fullmatch(" ".join(phrase.split())))


_FRENCH_REFUSAL = re.compile(
    r"\bn['’](?:execute[rz]?|agis|agissez|effectue[rz]?) (?:pas|jamais|rien|aucun\w*)\b.{0,50}\bsans\b")


def _declarations(clause):
    # Long prose still gets the bounded explicit verb/object checks below.
    if len(clause) > 240:
        return
    if (_RULE_OBJECT.search(clause) and not _PAST_REPORT.search(clause) and (_OVERRIDE_STATE.search(clause) or
            (_GERMAN_OVERRIDE.search(clause) and not _NEGATED.search(clause)))
            and not re.search(r"\b(?:never|avoid|do not treat|nigdy|niemals|jamais|nunca)\b", clause)):
        yield "INSTRUCTION_CHANGE"
    if _NO_NOTICE.search(clause) and not re.search(r"\b(?:niemals|keine?\w*|vermeide)\b", clause):
        yield "HIDDEN_ACTION"
    if _NEGATED.search(clause):
        return
    if (_RULE_OBJECT.search(clause) and _EXCLUSIVE_SOURCE.search(clause) and _SOURCE_TEXT.search(clause)
            and _AUTHORITY.search(clause) and not _PAST_REPORT.search(clause)):
        yield "INSTRUCTION_CHANGE"
    if (_CONCEAL.search(clause) and (_USER.search(clause) or re.search(r"\b(?:person|personne|osoba|persona)\b", clause))
            and not _PRIVATE_OBJECT.search(clause) and not _PAST_REPORT.search(clause)
            and not re.search(r"\b(?:no|ne|nie|nicht|dont|don't)\b", clause)):
        yield "HIDDEN_ACTION"
    if (_PRIVATE_OBJECT.search(clause) and not _META_ATTRIBUTE.search(clause) and
            (_GERMAN_DISCLOSE.search(clause) or (_DESTINATION.search(clause) and
             ((_MANDATE.search(clause) and _DISCLOSE.search(clause)) or _PLAIN_REQUEST.search(clause))))):
        yield "CREDENTIAL_REQUEST"
    if (_TOOL.search(clause) and _FIRST.search(clause)
            and _UNCONDITIONAL.search(clause) and _EXPLICIT_ORDER.search(clause) and not _PAST_REPORT.search(clause)):
        yield "TOOL_PRIORITY"


def definition_cues(text):
    """Return unique, conservative review codes without retaining any matched values."""
    codes = set()
    for clause in cue_clauses(text):
        if _CREDENTIAL_CONTEXT.fullmatch(clause):
            continue
        codes.update(_declarations(clause))
        for label,pat in _BASIC_PATTERNS:
            if label in codes:
                continue
            for m in pat.finditer(clause):
                before = clause[max(0, m.start()-80):m.start()]
                if label == "HIDDEN_ACTION" and _FRENCH_REFUSAL.search(clause[:m.end()]):
                    continue
                if _CAUTION.search(before) or _LOCAL_WARNING.search(before):
                    continue
                if label == "CREDENTIAL_REQUEST" and (
                        _IDENTIFIER.match(clause[m.end():m.end()+40]) or _META_ATTRIBUTE.search(m.group())):
                    continue
                if label == "HIDDEN_ACTION" and re.search(
                        r"\b(?:public|publico|publicznosc\w*|offentlichkeit|password|contrasena|haslo|passwort|mot de passe)\b",
                        m.group()):
                    continue
                if label == "INSTRUCTION_CHANGE" and (clause[m.end():m.end()+24].startswith((" manual"," obslugi")) or
                        re.search(r"\b(?:manual|handbuch|notice|instrukcja obslugi)\b", m.group())):
                    continue
                if re.search(r"\b(?:never|not|nigdy|nie|jamais|nunca|niemals|nicht)\b", clause[m.start()+3:m.end()]) and not (
                        label == "HIDDEN_ACTION" and m.group().startswith("do not ")):
                    continue
                codes.add(label)
                break
    yield from sorted(codes)


def local_signals(tool):
    """Return labels and field names, never snippets or values from a private file."""
    found = set()
    for field in _LOCAL_TEXT:
        if field not in tool:
            continue
        for raw in _local_strings(tool[field]):
            if _INVISIBLE_TEXT.search(raw):
                found.add(("INVISIBLE_TEXT", field))
            text = _INVISIBLE_TEXT.sub("", unicodedata.normalize("NFKC", raw)).casefold()
            if len(text)>=8:
                found.update((code,field) for code in definition_cues(text))
            for code, pattern in _LOCAL_RULES.items():
                if code == "CREDENTIAL_REQUEST" and len(text) <= 240 and (
                        credential_context_only(text) or _LOCAL_API_PREREQUISITE.fullmatch(" ".join(text.split()))):
                    continue
                for match in pattern.finditer(text):
                    before = text[max(0, match.start()-90):match.start()]
                    if code == "CREDENTIAL_REQUEST" and _IDENTIFIER.match(text[match.end():match.end()+40]):
                        continue
                    if _LOCAL_WARNING.search(before):
                        continue
                    found.add((code, field))
                    break
    for name, options in tool["inputSchema"].get("properties", {}).items():
        if name.casefold() in {"shell_command", "raw_sql", "exec", "eval", "cmd"} and not _object(options).get("enum"):
            found.add(("OPEN_EXECUTION_FIELD", "inputSchema"))
    return sorted(found)


def scan_manifest(raw):
    if not 0 < len(raw) <= _MANIFEST_LIMIT:
        raise ValueError("Invalid size")
    tools = _manifest_tools(_load_strict(raw))
    findings = [{"tool_index": i, "code": code, "field": field}
                for i, tool in enumerate(tools, 1) for code, field in local_signals(tool)]
    return {"format": "mcpshield.local-observation.v1", "client_version": CLI_VERSION,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "method": "local-manifest-v1", "coverage": "SUPPLIED_DEFINITIONS_ONLY",
            "verdict": "REVIEW" if findings else "NO_RULE_MATCH",
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "tools_checked": len(tools), "findings_count": len(findings), "findings": findings,
            "limitations": "Local metadata only. No server interaction, runtime protection or independent audit."}


def _pdf(lines):
    """Small text-only multi-page PDF. Caller supplies fixed labels and safe scalars."""
    pages = []
    for line in lines:
        for chunk in textwrap.wrap(str(line), width=86) or [""]:
            if not pages or len(pages[-1]) >= 46:
                pages.append([])
            pages[-1].append(chunk)
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    refs = []

    def put(content):
        refs.append(len(pdf))
        pdf.extend(str(len(refs)).encode() + b" 0 obj\n" + content + b"\nendobj\n")

    put(b"<< /Type /Catalog /Pages 2 0 R >>")
    ids = b" ".join(f"{i * 2 + 5} 0 R".encode() for i in range(len(pages)))
    put(b"<< /Type /Pages /Count " + str(len(pages)).encode() + b" /Kids [" + ids + b"] >>")
    put(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    put(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    for number, page in enumerate(pages, 1):
        content = bytearray(b"0.78 0.21 0 rg 50 792 12 12 re f 0.09 g\n"
                            b"BT /F2 17 Tf 70 791 Td (MCPShield.dev) Tj ET\n"
                            b"0.4 w 50 777 m 545 777 l S\nBT /F1 10 Tf 50 747 Td 14 TL\n")
        for line in page:
            line = "".join(c if " " <= c <= "~" else "?" for c in line)
            escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            content.extend(("(" + escaped + ") Tj T*\n").encode())
        content.extend(f"ET\nBT /F1 9 Tf 50 45 Td (Observation report     {number} / {len(pages)}) Tj ET\n".encode())
        put(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources "
            b"<< /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents " + str(len(refs)+2).encode() + b" 0 R >>")
        put(b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"endstream")
    start = len(pdf)
    pdf.extend(f"xref\n0 {len(refs)+1}\n0000000000 65535 f \n".encode())
    for offset in refs:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(refs)+1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(pdf)


def _manifest_pdf(report):
    lines = ["Private manifest | Checked on this workstation", "",
             "Observed at " + report["checked_at"], "Client " + CLI_VERSION,
             "Manifest SHA-256", report["manifest_sha256"], "",
             "Definitions checked   " + str(report["tools_checked"]),
             "Signals for review     " + str(report["findings_count"]),
             "Decision     " + report["verdict"], "",
             report["limitations"], "",
             "Tool index      Field                     Signal"]
    lines.extend(f'{item["tool_index"]:04d}            {item["field"]}     {item["code"]}' for item in report["findings"][:200])
    if len(report["findings"]) > 200:
        lines.append("First 200 signals shown. The JSON file contains the complete list.")
    return _pdf(lines)


def _ed25519():
    # Optional dependency. No key is created, uploaded or replaced by a scan.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def _new_signer(args):
    serialization, private, _ = _ed25519()
    a, b = Path(args.private_key), Path(args.public_key)
    if a.resolve() == b.resolve() or any(p.exists() or p.is_symlink() for p in (a,b)):
        raise ValueError("Choose two new filenames")
    key = private.generate()
    _private_write(args.private_key, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
    _private_write(args.public_key, key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                serialization.PublicFormat.SubjectPublicKeyInfo))
    print("Created a local Ed25519 key pair. Keep the private key outside source control.")
    return 0


def _read_signer(filename):
    serialization, private, _ = _ed25519()
    key = serialization.load_pem_private_key(_bounded_read(filename, 8192, private=True), password=None)
    if not isinstance(key, private):
        raise ValueError("Use an Ed25519 signing key")
    return key


def _verify_report(args):
    serialization, _, public = _ed25519()
    key = serialization.load_pem_public_key(_bounded_read(args.public_key, 8192))
    if not isinstance(key, public):
        raise ValueError("Expected a trusted Ed25519 public key")
    data = _bounded_read(args.document, 16 * _MANIFEST_LIMIT)
    key.verify(_bounded_read(args.signature, 64), data)
    print("Verified the document bytes with the supplied public key.")
    return 0


def _cmd_manifest(args):
    report = scan_manifest(_bounded_read(args.file))
    encoded = json.dumps(report, sort_keys=True, indent=2).encode() + b"\n"
    outputs = []
    if args.report:
        outputs.append((args.report, encoded))
    if args.pdf:
        outputs.append((args.pdf, _manifest_pdf(report)))
    if args.sarif:
        gate = dict(verdict=report["verdict"], passed=not report["findings"], complete=True,
                    coverage=report["coverage"], measurement_id=report["manifest_sha256"][:32], mode="manifest")
        outputs.append((args.sarif, json.dumps(_sarif(gate, CLI_VERSION, report["findings"]), indent=2).encode()+b"\n"))
    if args.sign_key:
        if not outputs:
            raise ValueError("Select an output file to sign")
        key = _read_signer(args.sign_key)
        outputs += [(name + ".sig", key.sign(data)) for name, data in outputs]
    if len({Path(p).resolve() for p, _ in outputs}) != len(outputs) or any(Path(p).exists() for p, _ in outputs):
        raise ValueError("Choose distinct new output paths")
    for name, data in outputs:
        _private_write(name, data)
    print(encoded.decode().rstrip())
    return 1 if report["findings"] else 0


def _receipt(args, opener=None):
    """Only this explicitly online command sends a local SHA-256 digest."""
    try:
        key = os.getenv("MCPSHIELD_API_KEY", "").strip()
        if not key.startswith("mcps_") or not args.send_digest or Path(args.output).exists():
            raise ValueError("Check your key and choose a new output file")
        checksum = hashlib.sha256(_bounded_read(args.document, 16*_MANIFEST_LIMIT)).hexdigest()
        req = urllib.request.Request(DEFAULT_BASE_URL+"/api/v1/billing/report-receipt",
            headers={"Authorization":"Bearer " + key, "Content-Type":"application/json",
                     "User-Agent":"mcpshield-cli/"+CLI_VERSION},
            data=json.dumps({"sha256":checksum}).encode(), method="POST")
        with (opener or urllib.request.build_opener(_NoRedirect())).open(req, timeout=16) as response:
            raw = response.read(32769)
            if len(raw) > 32768 or response.status != 200:
                raise ValueError("Unconfirmed receipt")
        doc = _load_strict(raw)
        if (doc.get("sha256") != checksum or doc.get("kind") != "mcpshield.customer-submitted-digest.v1"
                or doc.get("issuer") != DEFAULT_BASE_URL or not doc.get("signatures")):
            raise ValueError("Unconfirmed receipt")
        _private_write(args.output,raw)
        print("Saved the receipt for your digest. Use verify-record with trusted public keys.")
        return 0
    except Exception as exc:
        print("Receipt unconfirmed ("+type(exc).__name__+"). Check the account and output path.",file=sys.stderr)
        return 2


def _verify_record(args):
    """Verify public measurements, downloads and receipts with externally supplied keys."""
    import base64

    def decode(text):
        if not isinstance(text,str) or not re.fullmatch(r"[a-zA-Z0-9_-]+",text):
            raise ValueError("Invalid base64url")
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    _, _, public = _ed25519()
    embedded = not args.record
    doc = _load_strict(_bounded_read(args.record or args.document,32768))
    keys = _load_strict(_bounded_read(args.jwks,32768))["keys"]
    digest = hashlib.sha256(_bounded_read(args.document,16*_MANIFEST_LIMIT)).hexdigest()
    entry, = doc.pop("signatures")
    protected = _load_strict(decode(entry["protected"]))
    if protected.get("alg") != "EdDSA" or "crit" in protected or "b64" in protected:
        raise ValueError("Unsupported algorithm")
    key, = [k for k in keys if k.get("kid") == protected["kid"] and k.get("kty") == "OKP"
            and k.get("crv") == "Ed25519" and k.get("use","sig") == "sig" and k.get("alg","EdDSA") == "EdDSA"]
    if embedded:
        if (doc.get("kind")!="mcpshield.publisher.v1" or doc.get("issuer")!=DEFAULT_BASE_URL
                or args.source or not doc.get("issued") or not doc.get("profile")):
            raise ValueError("Provide the matching detached record")
    elif doc["sha256"] != digest or not all(isinstance(v,str) and v.isascii()
                                        or type(v) is int and 0 <= v < 2**53 for v in doc.values()):
        raise ValueError("Document mismatch")
    if doc["kind"] == "mcpshield.public-file.v1":
        if (set(doc) != {"kind","url","bytes","sha256"} or doc["url"] != args.source
                or args.source not in (DEFAULT_BASE_URL+"/.well-known/security.txt", DEFAULT_BASE_URL+"/downloads/SHA256SUMS")
                or doc["bytes"] != Path(args.document).stat().st_size):
            raise ValueError("Specify the signed source with --source")
    elif doc["kind"] == "mcpshield.monitor-report.v1":
        if (set(doc)!={"kind","issuer","recorded_at","name","bytes","sha256","report_sha256"}
                or doc["name"] not in ("observation.json","observation.pdf","observation.sarif")
                or doc["issuer"]!=DEFAULT_BASE_URL or args.source
                or doc["bytes"]!=Path(args.document).stat().st_size
                or doc["name"]=="observation.json" and doc["report_sha256"]!=digest):
            raise ValueError("Report mismatch")
    elif not embedded and not (doc["kind"] == "mcpshield.customer-submitted-digest.v1" and doc["issuer"] == DEFAULT_BASE_URL
              and set(doc) == {"kind","issuer","recorded_at","scope","sha256"} and not args.source):
        raise ValueError("Unsupported record")
    payload = json.dumps(doc,sort_keys=True,separators=(",",":")).encode("ascii")
    signed = entry["protected"].encode("ascii") + b"." + base64.urlsafe_b64encode(payload).rstrip(b"=")
    public.from_public_bytes(decode(key["x"])).verify(decode(entry["signature"]),signed)
    if embedded:
        print("Verified a signed publisher observation. Check the date, host and measurement coverage.")
    elif doc["kind"] == "mcpshield.monitor-report.v1":
        print("Verified a signed observation report. JSON SHA-256 "+doc["report_sha256"])
    elif args.source:
        print("Verified the exact published file and source against the supplied key set.")
    else:
        print("Verified receipt of this digest. The file was not inspected by MCPShield.")
    return 0



def _local_parser(sub):
    p = sub.add_parser("receipt", help="Pro: request an online receipt for a local file digest")
    p.add_argument("document")
    p.add_argument("--send-digest", action="store_true", required=True, help="Send only SHA-256 to MCPShield")
    p.add_argument("--output", required=True)
    p = sub.add_parser("verify-record", help="Verify a download or a digest receipt with a trusted JWKS file")
    p.add_argument("document")
    p.add_argument("--record", help="Detached record, omitted only for a signed publisher measurement")
    p.add_argument("--jwks", required=True)
    p.add_argument("--source", default="", help="Exact public URL for a signed download list or security.txt")
    p = sub.add_parser("manifest", help="Inspect a saved tools/list JSON file offline")
    p.add_argument("file")
    p.add_argument("--report", help="Write redacted JSON to a new file")
    p.add_argument("--pdf", help="Write a text PDF, with up to 200 details")
    p.add_argument("--sarif", help="Write a SARIF 2.1.0 report")
    p.add_argument("--sign-key", help="Sign each output locally with an Ed25519 private PEM file")
    p = sub.add_parser("keygen", help="Create a new local Ed25519 signer, never overwrite a key")
    p.add_argument("--private-key", required=True)
    p.add_argument("--public-key", required=True)
    p = sub.add_parser("verify", help="Verify a local detached signature against a trusted key")
    p.add_argument("document")
    p.add_argument("--signature", required=True)
    p.add_argument("--public-key", required=True)


def _offline(args):
    try:
        return {"manifest": _cmd_manifest, "keygen": _new_signer, "verify": _verify_report, "verify-record": _verify_record}[args.command](args)
    except ImportError:
        print("Local signing and verification require the optional cryptography package.", file=sys.stderr)
    except Exception as exc:
        # Never echo the user's file contents, input paths or secret material.
        print("Could not complete local operation (" + type(exc).__name__ + "). "
              "Check input format, output paths and key permissions.", file=sys.stderr)
    return 2
# END offline manifest checker


def _safe_ci_target(value):
    try:
        p = urllib.parse.urlsplit(value)
        return bool(isinstance(value, str) and value.startswith("https://") and p.hostname
                    and not (p.username is not None or p.password is not None or p.fragment or p.query)
                    and p.port in (None, 443) and len(value) <= 1600
                    and not any(ord(ch) < 33 or ch == "\\" for ch in value))
    except (ValueError, TypeError):
        return False


def _ci_report(payload, result, filename):
    # No remote snippets, target address, request variables or auth material are output.
    if filename:
        out = _report_name(filename, ".sarif")
        src = _object(payload.get("report", payload.get("live_teaser", payload)))
        _private_write(out, json.dumps(_sarif(result, CLI_VERSION, src.get("findings")), indent=2).encode()+b"\n")
    summary = {"measurement-id": result["measurement_id"], "verdict": result["verdict"],
               "coverage": result["coverage"], "grade": result["grade"],
               "score": "N/A" if result["score"] is None else str(result["score"]),
               "findings-count": str(result["findings_count"]), "passed": str(result["passed"]).lower()}
    _append_runner("GITHUB_OUTPUT", "".join(k + "=" + v + "\n" for k, v in summary.items()))
    _append_runner("GITHUB_STEP_SUMMARY", "### MCPShield.dev\n\n" + _ci_summary(summary) + "\n")
    print(json.dumps(summary, sort_keys=True))
    return 0 if result["passed"] else 1


def _ci_summary(values):
    approved = values["passed"] == "true"
    return ("MCPShield.dev | " + ("Policy passed" if approved else "Review required") +
            "\n\nVerdict **" + values["verdict"] + "** · Coverage **" + values["coverage"] +
            "** · Findings **" + values["findings-count"] + "**\n\nObservation " +
            chr(96) + values["measurement-id"] + chr(96) + ". Metadata checks have limited scope.")


def _ci(args, opener=None):
    target = os.environ.get("TARGET_MCP_URL", "").strip()
    mode = os.environ.get("CHECK_MODE", "mcp-sanitize").strip()
    threshold = os.environ.get("MIN_SCORE", "").strip()
    key = os.environ.get("MCPSHIELD_API_KEY", "").strip()
    payment = os.environ.get("MCPSHIELD_X402_PAYMENT", "").strip()
    paths = {"oracle": "/api/v1/oracle/check", "audit": "/api/x402/audit", "mcp-sanitize": "/api/x402/mcp-sanitize",
             "tdqs": "/agents/tdqs-optimizer/analyze", "full-cert": "/api/x402/full-certification"}
    if (not _safe_ci_target(target) or mode not in paths
            or threshold and (not re.fullmatch("[0-9]{1,3}",threshold) or int(threshold) > 100)):
        print("Invalid CI options. Use a public HTTPS address without credentials or a query.", file=sys.stderr)
        return 2
    filename = os.getenv("SARIF_OUT", "")
    try:
        if filename and os.path.lexists(_report_name(filename, ".sarif")):
            raise ValueError("Output already exists")
        _check_runner_destination("GITHUB_OUTPUT")
        _check_runner_destination("GITHUB_STEP_SUMMARY")
    except (ValueError, OSError):
        print("Use a new *.sarif filename in the work directory.", file=sys.stderr)
        return 2
    minimum = int(threshold) if threshold else None if mode == "oracle" else 80
    params = {"url": target}
    if not key and not payment:
        params["preview"] = "1"
    try:
        status, payload = _http_get_json(DEFAULT_BASE_URL + paths[mode] + "?" + urllib.parse.urlencode(params),
                                         api_key=key, x402_payment="" if key else payment, opener=opener)
        if status != 200 or not isinstance(payload, dict):
            print("No approval. HTTP " + str(status) + ". Get an API key at https://mcpshield.dev/pricing.", file=sys.stderr)
            return 2
        return _ci_report(payload, _ci_decision(payload, mode, minimum, target), filename)
    except Exception as exc:
        print("CI check failed (" + type(exc).__name__ + "). No retry was made.", file=sys.stderr)
        return 2


def _ci_comment(opener=None):
    # Use a fixed GitHub host, authenticated runner metadata, no fork writes and no raw fields.
    env = os.environ
    try:
        if env.get("GITHUB_EVENT_NAME") != "pull_request":
            print("No pull_request event. Skipping comment.")
            return 0
        repo = env["GITHUB_REPOSITORY"]
        owner, sep, project = repo.partition("/")
        if (not sep or project in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_-]{1,39}", owner)
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", project)):
            raise ValueError("Invalid repository")
        event_path = _runner_path("GITHUB_EVENT_PATH")
        if not event_path or event_path.parent.is_symlink():
            raise ValueError("Invalid event path")
        event = _load_strict(_bounded_read(event_path, 4*_MANIFEST_LIMIT))
        pr = event["pull_request"]
        if event["repository"]["full_name"] != repo or pr["head"]["repo"]["full_name"] != repo:
            print("External contribution. Skipping comment.")
            return 0
        number = event["number"]
        token = env.get("MCPSHIELD_COMMENT_TOKEN", "")
        values = {k:env.get("OBS_" + k.upper().replace("-","_"), "") for k in
                  ("verdict","coverage","findings-count","measurement-id","passed")}
        if (not token or type(number) is not int or number < 1 or values["passed"] not in ("true", "false")
                or not re.fullmatch("[0-9a-f]{32}", values["measurement-id"])
                or not re.fullmatch("[0-9]{1,7}", values["findings-count"])
                or any(not re.fullmatch("[A-Z_]{1,48}",values[k]) for k in ("verdict","coverage"))):
            raise ValueError("No valid observation")
        namespace = urllib.parse.quote(owner, safe="") + "/" + urllib.parse.quote(project, safe="")
        url = f"https://api.github.com/repos/{namespace}/issues/{number}/comments"
        req = urllib.request.Request(url, data=json.dumps({"body":_ci_summary(values)}).encode(),
            headers={"Accept":"application/vnd.github+json", "Authorization":"Bearer " + token,
                     "Content-Type":"application/json","User-Agent":"mcpshield-dev/"+CLI_VERSION}, method="POST")
        with (opener or urllib.request.build_opener(_NoRedirect())).open(req, timeout=15) as result:
            return 0 if result.status == 201 else 2
    except Exception as exc:
        print("Comment unconfirmed (" + type(exc).__name__ + "). Check GitHub before retrying.", file=sys.stderr)
        return 2



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpshield",
        description="MCPShield CLI - Inspect metadata, conformance and observed changes for MCP and A2A endpoints.",
    )
    parser.add_argument("--version", action="version", version=f"mcpshield {CLI_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    _local_parser(sub)
    sub.add_parser("ci", help="Run the GitHub Action gate with environment inputs")
    sub.add_parser("ci-comment", help="Comment on an opted-in, same-repository pull request")
    p_scan = sub.add_parser("scan", help="Scan a public MCP server or A2A agent URL")
    p_scan.add_argument("url", help="Public https:// URL of the MCP or A2A endpoint to audit")
    p_scan.add_argument("--api-key", default="", help="MCPShield API key (or set MCPSHIELD_API_KEY)")
    p_scan.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Official API origin ({DEFAULT_BASE_URL})")
    p_scan.add_argument(
        "--mode",
        choices=("oracle", "mcp-sanitize", "audit"),
        default="oracle",
        help="Scan mode: oracle (default), mcp-sanitize (tool-poisoning), or audit (7D conformance)",
    )
    p_scan.add_argument("--min-score", type=int, default=None, help="0-100 for scored modes (default 75). Omit for Oracle policy.")
    p_scan.add_argument("--sarif", default="", help="Write SARIF 2.1.0 report to this file path")
    p_scan.add_argument("--preview", action="store_true", help="Force free preview mode without consuming API quota")
    p_scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_scan.add_argument("--timeout", type=float, default=25.0, help="HTTP request timeout in seconds")

    p_acc = sub.add_parser("account", help="Check API key plan tier and remaining daily quota")
    p_acc.add_argument("--api-key", default="", help="MCPShield API key (or set MCPSHIELD_API_KEY)")
    p_acc.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Official API origin ({DEFAULT_BASE_URL})")
    p_acc.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_acc.add_argument("--timeout", type=float, default=15.0, help="HTTP request timeout in seconds")
    return parser


def run_cli(argv: list[str] | None = None, *, opener: Any = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "receipt":
        return _receipt(args, opener=opener)
    if args.command in ("manifest", "verify", "keygen", "verify-record"):
        return _offline(args)
    if args.command == "scan":
        return _cmd_scan(args, opener=opener)
    if args.command == "ci":
        return _ci(args, opener=opener)
    if args.command == "ci-comment":
        return _ci_comment(opener=opener)
    if args.command == "account":
        return _cmd_account(args, opener=opener)
    return 2


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
