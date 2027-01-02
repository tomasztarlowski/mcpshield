#!/usr/bin/env python3
"""Zero-dependency STDIO-to-Streamable-HTTP MCP bridge & CLI for MCPShield (https://mcpshield.dev)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import stat
import re
from pathlib import Path
import urllib.parse
import urllib.request
from typing import Any


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward a bearer credential to a different address.
        return None



DEFAULT_ENDPOINT = "https://mcpshield.dev/mcp"
SERVER_VERSION = "1.4.25"
PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOLS = ("2025-03-26", "2025-06-18", PROTOCOL_VERSION)

TOOLS_SPEC: list[dict[str, Any]] = [{'name': 'scan_mcp_tool_poisoning',
  'title': 'Scan Remote MCP Server for Tool-Poisoning',
  'description': "Inspect a remote MCP server's tools/list definitions for tool-poisoning, hidden "
                 'prompt-injection directives, credential exfiltration, Unicode steganography, and unsafe '
                 'execution schemas. Use when auditing an external MCP server before connecting to it. Do '
                 'NOT use for general A2A Agent Card/TLS/JWS audits (call audit_agent_conformance instead) '
                 'or for fetching regular web pages (call sanitize_web_markdown instead). Returns a free '
                 'detector preview. For a live scan use X-API-Key from https://mcpshield.dev/pricing or '
                 'x402_payment ($0.008 USDC). The optional deep pass requires a Pro or Enterprise key.',
  'annotations': {'title': 'Scan Remote MCP Server for Tool-Poisoning',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'url': {'type': 'string',
                                         'format': 'uri',
                                         'minLength': 8,
                                         'maxLength': 1024,
                                         'description': 'Public HTTP/HTTPS endpoint of the remote MCP '
                                                        'server (e.g. https://example.com/mcp).'},
                                 'deep': {'type': 'boolean',
                                          'default': False,
                                          'description': 'Opt in to additional multilingual metadata '
                                                         'checks. Requires a Pro or Enterprise API key in '
                                                         'the HTTP header.'},
                                 'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.008 USDC) to '
                                                                 'execute the live remote scan.'}},
                  'required': ['url']},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'target_url': {'type': 'string'},
                                  'detectors': {'type': 'array', 'items': {'type': 'string'}},
                                  'tools_scanned': {'type': 'integer'},
                                  'trust_score': {'type': ['integer', 'null']},
                                  'grade': {'type': 'string'},
                                  'verdict': {'type': 'string'},
                                  'findings_count': {'type': 'integer'},
                                  'live_teaser': {'type': 'object'},
                                  'report': {'type': 'object'},
                                  'receipt': {'type': 'object'},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}}},
                   'required': ['mode']}},
 {'name': 'sanitize_web_markdown',
  'title': 'Fetch & Sanitize Web Page to Safe Markdown',
  'description': 'Fetch a public HTTP/HTTPS web page through an SSRF-isolated firewall, convert HTML to '
                 'clean Markdown, neutralize embedded prompt-injection directives, and redact PII (emails, '
                 'phones, JWTs, API keys). Use when an agent needs to read untrusted web content safely. '
                 'Do NOT use to scan MCP tool schemas (call scan_mcp_tool_poisoning instead) or audit A2A '
                 'Agent Cards (call audit_agent_conformance instead). Returns a free 360-character '
                 'sanitized preview by default, or full Markdown with x402_payment ($0.002 USDC).',
  'annotations': {'title': 'Fetch & Sanitize Web Page to Safe Markdown',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'url': {'type': 'string',
                                         'format': 'uri',
                                         'minLength': 8,
                                         'maxLength': 1024,
                                         'description': 'Public HTTP/HTTPS web page URL to fetch and '
                                                        'sanitize.'},
                                 'redact_pii': {'type': 'boolean',
                                                'default': True,
                                                'description': 'Whether to redact emails, phone numbers, '
                                                               'JWTs, and API keys from the output.'},
                                 'max_chars': {'type': 'integer',
                                               'minimum': 256,
                                               'maximum': 100000,
                                               'default': 24000,
                                               'description': 'Maximum character length of the returned '
                                                              'sanitized Markdown (256-100000).'},
                                 'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.002 USDC) '
                                                                 'for full Markdown output.'}},
                  'required': ['url']},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'target_url': {'type': 'string'},
                                  'title': {'type': 'string'},
                                  'preview_excerpt': {'type': 'string'},
                                  'markdown': {'type': 'string'},
                                  'word_count': {'type': 'integer'},
                                  'injections_stripped_count': {'type': 'integer'},
                                  'pii_redacted_count': {'type': 'integer'},
                                  'safety_verdict': {'type': 'string'},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}}},
                   'required': ['mode']}},
 {'name': 'audit_agent_conformance',
  'title': 'Audit A2A/MCP Agent 7-Dimension Conformance',
  'description': 'Run a 7-dimension security and protocol conformance audit (TLS, A2A v1.0 Agent Card '
                 'schema, RFC 8785 Ed25519 JWS signatures, SSRF hygiene, JSON-RPC resilience, prompt '
                 'injection, and x402 payment safety) against a public agent URL. Use when evaluating '
                 'overall trustworthiness of an A2A or hybrid agent endpoint. Do NOT use solely for MCP '
                 'tools/list poisoning checks (call scan_mcp_tool_poisoning instead) or x402 '
                 'invoice/wallet verification (call verify_x402_payment instead). Returns a free audit '
                 'checklist preview by default, or executes the full 7D audit with x402_payment ($0.01 '
                 'USDC).',
  'annotations': {'title': 'Audit A2A/MCP Agent 7-Dimension Conformance',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'url': {'type': 'string',
                                         'format': 'uri',
                                         'minLength': 8,
                                         'maxLength': 1024,
                                         'description': 'Public HTTP/HTTPS base URL of the target A2A/MCP '
                                                        'agent to audit.'},
                                 'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.01 USDC) to '
                                                                 'run the full 7D audit.'}},
                  'required': ['url']},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'target_url': {'type': 'string'},
                                  'checks': {'type': 'array', 'items': {'type': 'string'}},
                                  'score': {'type': ['integer', 'null']},
                                  'grade': {'type': 'string'},
                                  'verdict': {'type': 'string'},
                                  'findings_count': {'type': 'integer'},
                                  'badge_svg_url': {'type': 'string'},
                                  'seal_svg_url': {'type': 'string'},
                                  'live_teaser': {'type': 'object'},
                                  'report': {'type': 'object'},
                                  'receipt': {'type': 'object'},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}}},
                   'required': ['mode']}},
 {'name': 'verify_x402_payment',
  'title': 'Verify Pre-Payment x402 Invoice & Wallet Risk',
  'description': 'Evaluate an HTTP 402 / x402 payment invoice, recipient wallet address (EVM, Solana, or '
                 'TRON), token contract, price ceiling, and counterparty reputation before sending '
                 'on-chain funds, returning an ALLOW, REVIEW, or BLOCK verdict. Use before an agent '
                 'executes an x402 micropayment. Do NOT use for general A2A conformance audits (call '
                 'audit_agent_conformance instead) or agent discovery (call route_a2a_agents instead). '
                 'Supply at least one of url, pay_to, or payment_required_header. Returns a free verdict '
                 'preview by default, or full reasons and counterparty telemetry with x402_payment ($0.003 '
                 'USDC).',
  'annotations': {'title': 'Verify Pre-Payment x402 Invoice & Wallet Risk',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'url': {'type': 'string',
                                         'format': 'uri',
                                         'maxLength': 1024,
                                         'description': 'Optional public x402 endpoint URL to probe for '
                                                        'HTTP 402 challenges.'},
                                 'expected_pay_to': {'description': 'Buyer-supplied recipient from a '
                                                                    'trusted source, independent of the '
                                                                    'invoice. Use one address for every '
                                                                    'option or a CAIP-2 network-to-address '
                                                                    'map. Without a match on every option '
                                                                    'PayGuard cannot return ALLOW.',
                                                     'oneOf': [{'type': 'string',
                                                                'minLength': 32,
                                                                'maxLength': 44},
                                                               {'type': 'object',
                                                                'minProperties': 1,
                                                                'additionalProperties': False,
                                                                'properties': {'eip155:8453': {'type': 'string',
                                                                                               'minLength': 32,
                                                                                               'maxLength': 44},
                                                                               'eip155:42161': {'type': 'string',
                                                                                                'minLength': 32,
                                                                                                'maxLength': 44},
                                                                               'eip155:137': {'type': 'string',
                                                                                              'minLength': 32,
                                                                                              'maxLength': 44},
                                                                               'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': {'type': 'string',
                                                                                                                           'minLength': 32,
                                                                                                                           'maxLength': 44},
                                                                               'tron:0x2b6653dc': {'type': 'string',
                                                                                                   'minLength': 32,
                                                                                                   'maxLength': 44}}}]},
                                 'pay_to': {'type': 'string',
                                            'maxLength': 128,
                                            'description': 'Optional recipient EVM (0x...), Solana '
                                                           '(Base58), or TRON (T...) wallet address.'},
                                 'network': {'type': 'string',
                                             'maxLength': 64,
                                             'description': 'Optional CAIP-2 network ID or chain label '
                                                            "(e.g. 'eip155:8453', 'Base', 'Solana', "
                                                            "'TRON')."},
                                 'amount_usdc': {'type': 'number',
                                                 'minimum': 0,
                                                 'maximum': 1000000,
                                                 'description': 'Optional invoice amount in USDC/USDT.'},
                                 'max_price_usd': {'type': 'number',
                                                   'minimum': 0,
                                                   'maximum': 1000000,
                                                   'description': 'Optional buyer maximum acceptable price '
                                                                  'ceiling in USD.'},
                                 'payment_required_header': {'type': 'string',
                                                             'maxLength': 8192,
                                                             'description': 'Optional Base64-encoded '
                                                                            'Payment-Required HTTP 402 '
                                                                            'header to inspect.'},
                                 'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.003 USDC) '
                                                                 'for full detailed verdict.'}}},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'recipient_status': {'type': 'string',
                                                       'enum': ['NOT_PROVIDED',
                                                                'UNVERIFIED',
                                                                'MATCH',
                                                                'MISMATCH']},
                                  'explanation': {'type': 'object',
                                                  'properties': {'category': {'type': 'string'},
                                                                 'reason': {'type': 'string'},
                                                                 'next_step': {'type': 'string'}},
                                                  'required': ['category', 'reason', 'next_step'],
                                                  'additionalProperties': False},
                                  'verdict': {'type': 'string', 'enum': ['ALLOW', 'REVIEW', 'BLOCK']},
                                  'risk_score': {'type': 'integer'},
                                  'reasons_count': {'type': 'integer'},
                                  'reasons': {'type': 'array', 'items': {'type': 'object'}},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}}},
                   'required': ['mode']}},
 {'name': 'route_a2a_agents',
  'title': 'Route & Rank Indexed A2A/MCP Agents',
  'description': 'Search and rank live, online A2A, MCP, and x402 agents that match a specific task or '
                 'capability query, scored by skill relevance, latency, reputation, and price ceiling. Use '
                 'when choosing the best external agent for a concrete task. Do NOT use for global index '
                 'counts or browsing the full live directory (call get_agent_index_stats instead). Returns '
                 'a free top-1 recommendation teaser by default, or full ranked top-5 results when '
                 'x402_payment ($0.005 USDC) is supplied.',
  'annotations': {'title': 'Route & Rank Indexed A2A/MCP Agents',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'query': {'type': 'string',
                                           'minLength': 2,
                                           'maxLength': 256,
                                           'description': 'Task, domain, or capability query (e.g. '
                                                          "'security audit', 'web scraping', 'DeFi "
                                                          "oracle')."},
                                 'max_price_usd': {'type': 'number',
                                                   'minimum': 0,
                                                   'maximum': 1000,
                                                   'description': 'Optional maximum acceptable price per '
                                                                  'call in USD.'},
                                 'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.005 USDC) to '
                                                                 'unlock full top-5 ranking.'}},
                  'required': ['query']},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'query': {'type': 'string'},
                                  'evaluated_agents': {'type': 'integer'},
                                  'top_teaser': {'type': 'array', 'items': {'type': 'object'}},
                                  'recommendations': {'type': 'array', 'items': {'type': 'object'}},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}}},
                   'required': ['mode']}},
 {'name': 'get_agent_index_stats',
  'title': 'Get Live Agent Index Statistics & Feed',
  'description': 'Return A2A/MCP/x402 directory counts, 3 sample endpoints, and multi-chain x402 pricing '
                 '(Base, Arbitrum, Polygon, Solana USDC, TRON USDT) for exporting the complete live '
                 'directory. Use when checking network coverage or fetching the full agent index snapshot. '
                 'Do NOT use to search or rank agents for a specific task (call route_a2a_agents instead). '
                 'Returns a free 3-agent summary by default, or the full online agent directory when '
                 'x402_payment ($0.01 USDC) is supplied.',
  'annotations': {'title': 'Get Live Agent Index Statistics & Feed',
                  'readOnlyHint': True,
                  'destructiveHint': False,
                  'idempotentHint': True,
                  'openWorldHint': True},
  'inputSchema': {'type': 'object',
                  'additionalProperties': False,
                  'properties': {'x402_payment': {'type': 'string',
                                                  'maxLength': 8192,
                                                  'description': 'Optional Base64 x402 v2 X-PAYMENT / '
                                                                 'PAYMENT-SIGNATURE proof ($0.01 USDC) to '
                                                                 'unlock the full live directory.'}}},
  'outputSchema': {'type': 'object',
                   'properties': {'mode': {'type': 'string',
                                           'enum': ['free_preview',
                                                    'paid_x402_mcp',
                                                    'payment_required',
                                                    'error']},
                                  'total_live_agents': {'type': 'integer'},
                                  'sample_agents': {'type': 'array', 'items': {'type': 'object'}},
                                  'agents': {'type': 'array', 'items': {'type': 'object'}},
                                  'upgrade_via_x402': {'type': 'object'},
                                  'error': {'type': 'string'},
                                  'execution_status': {'type': 'string',
                                                       'enum': ['completed',
                                                                'preview',
                                                                'incomplete',
                                                                'payment_required',
                                                                'offer_only',
                                                                'error']},
                                  'settlement_status': {'type': 'string',
                                                        'enum': ['quota',
                                                                 'none',
                                                                 'verified',
                                                                 'simulation']},
                                  'api_key_access': {'type': 'object',
                                                     'required': ['url', 'header', 'instructions'],
                                                     'properties': {'url': {'type': 'string'},
                                                                    'header': {'const': 'X-API-Key'},
                                                                    'instructions': {'type': 'string'}}},
                                  'agents_location': {'type': 'string',
                                                      'description': 'Full catalog rows are in the JSON '
                                                                     'string at content[0].text.'}},
                   'required': ['mode']}}]

def _post_jsonrpc(endpoint: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    if endpoint != DEFAULT_ENDPOINT:
        raise ValueError("Use the official MCPShield endpoint")
    req = urllib.request.Request(
        DEFAULT_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": f"mcpshield-mcp-bridge/{SERVER_VERSION}",
        },
        method="POST",
    )
    req.add_header("MCP-Protocol-Version", PROTOCOL_VERSION)
    key = os.getenv("MCPSHIELD_API_KEY", "").strip()
    if key:
        req.add_header("X-API-Key", key)
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=25) as resp:
        if resp.status == 202:
            return None
        body = resp.read().decode("utf-8").strip()
        return json.loads(body) if body else None


def _rpc_error(code, message, ident=None):
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def handle_local_or_remote(msg, endpoint, *, batch=False):
    """Discover locally. Only an individual, well-formed tool request can spend quota."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _rpc_error(-32600, "Invalid Request")
    method, ident, args = msg.get("method"), msg.get("id"), msg.get("params", {})
    if ("method" not in msg and type(ident) in (str, int)
            and ("result" in msg) != ("error" in msg)
            and isinstance(msg.get("result", msg.get("error")), dict)):
        return None
    if not isinstance(method, str) or not method or "error" in msg or "result" in msg:
        return _rpc_error(-32600, "Invalid Request")
    if method.startswith("notifications/"):
        if "id" in msg or not isinstance(args, dict):
            return _rpc_error(-32600, "Invalid notification")
        return None
    if type(ident) not in (str, int):
        return _rpc_error(-32600, "MCP requests require a string or integer id")
    if not isinstance(args, dict):
        return _rpc_error(-32602, "Expected params object", ident)
    result = {}
    if method == "initialize":
        if batch:
            return _rpc_error(-32600, "Initialize outside the batch", ident)
        offered = args.get("protocolVersion", PROTOCOL_VERSION)
        if not isinstance(offered, str):
            return _rpc_error(-32602, "Invalid protocol version", ident)
        result = {
            "protocolVersion": offered if offered in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "dev.mcpshield/mcpshield", "version": SERVER_VERSION},
        }
    elif method == "tools/list":
        if args.get("cursor") is not None:
            return _rpc_error(-32602, "Unknown cursor", ident)
        result = {"tools": TOOLS_SPEC}
    elif method == "tools/call":
        if batch:
            return _rpc_error(-32602, "Send tool calls separately for independent accounting", ident)
        if (not isinstance(args.get("name"), str)
                or args["name"] not in {tool["name"] for tool in TOOLS_SPEC}
                or not isinstance(args.get("arguments", {}), dict)
                or not isinstance(args.get("_meta", {}), dict)):
            return _rpc_error(-32602, "Invalid tool or arguments", ident)
        try:
            reply = _post_jsonrpc(endpoint, msg)
        except (OSError, ValueError, RecursionError):
            return _rpc_error(-32000, "Upstream MCPShield request failed", ident)
        if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
                or type(reply.get("id")) is not type(ident) or reply["id"] != ident
                or ("result" in reply) == ("error" in reply)
                or not isinstance(reply.get("result", reply.get("error")), dict)):
            return _rpc_error(-32000, "Unexpected upstream response", ident)
        return reply
    elif method != "ping":
        return _rpc_error(-32601, "Method not found", ident)
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def _dispatch(msg, endpoint):
    if not isinstance(msg, list):
        return handle_local_or_remote(msg, endpoint)
    if not 1 <= len(msg) <= 16:
        return _rpc_error(-32600, "Expected a batch of 1 to 16 messages")
    replies = [reply for item in msg if (reply := handle_local_or_remote(item, endpoint, batch=True))]
    ids = [r["id"] for r in replies if r["id"] is not None]
    if len(set(ids)) != len(ids):
        return _rpc_error(-32600, "Duplicate request id")
    return replies or None


def run_stdio_bridge(endpoint: str) -> None:
    """Serve MCP over newline-delimited STDIO with offline introspection and live remote execution."""
    negotiated = None
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if isinstance(msg, list) and negotiated in ("2025-06-18", "2025-11-25"):
                reply = _rpc_error(-32600, "Batch messages require the legacy protocol")
            else:
                reply = _dispatch(msg, endpoint)
            if isinstance(msg, dict) and msg.get("method") == "initialize" and reply and "result" in reply:
                negotiated = reply["result"]["protocolVersion"]
        except (ValueError, RecursionError):
            reply = _rpc_error(-32700, "Parse error")
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def run_preview_scan(target_url: str, base_url: str = "https://mcpshield.dev") -> None:
    q = urllib.parse.urlencode({"url": target_url, "preview": "1"})
    if base_url.rstrip("/") != "https://mcpshield.dev" or _endpoint_key(target_url, False) is None:
        raise ValueError("Invalid preview request")
    url = f"https://mcpshield.dev/api/x402/mcp-sanitize?{q}"
    req = urllib.request.Request(url, headers={"User-Agent": f"mcpshield-mcp-bridge/{SERVER_VERSION}"})
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as resp:
        print(resp.read().decode("utf-8"))


def _fetch_json(url: str, headers: dict[str, str] | None = None, timeout: int = 25) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": f"mcpshield-ci-gate/{SERVER_VERSION}"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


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


def _new_output(path, data):
    with os.fdopen(_regular_descriptor(path, os.O_WRONLY, create=True), "wb") as f:
        f.write(data.encode("utf-8"))


def run_ci_gate(
    target_url: str,
    *,
    mode: str = "mcp-sanitize",
    min_score: int | None = None,
    sarif_out: str | None = None,
    summary_out: str | None = None,
    x402_payment: str | None = None,
    base_url: str = "https://mcpshield.dev",
) -> int:
    """Run MCPShield CI Security Gate, optionally writing SARIF 2.1.0 and GitHub Job Summary."""
    base = "https://mcpshield.dev"
    mode_norm = (mode or "mcp-sanitize").strip().lower()
    headers: dict[str, str] = {}
    params: dict[str, str] = {"url": target_url}
    api_key = os.getenv("MCPSHIELD_API_KEY", "").strip()
    if (_endpoint_key(target_url, False) is None or
            base_url.rstrip("/") != base):
        print("Check the target URL and credential destination.", file=sys.stderr)
        return 2
    if api_key:
        headers["X-API-Key"] = api_key
    elif x402_payment and x402_payment.strip():
        headers["X-PAYMENT"] = x402_payment.strip()
    else:
        params["preview"] = "1"

    path_map = {
        "mcp-sanitize": "/api/x402/mcp-sanitize",
        "audit": "/api/x402/audit",
        "tdqs": "/agents/tdqs-optimizer/analyze",
        "full-cert": "/api/x402/full-certification",
        "oracle": "/api/v1/oracle/check",
    }
    if mode_norm not in path_map:
        print(f"Unsupported --mode: {mode_norm}", file=sys.stderr)
        return 2

    query_url = f"{base}{path_map[mode_norm]}?{urllib.parse.urlencode(params)}"
    if min_score is None and mode_norm != "oracle":
        min_score = 80
    if min_score is not None and _uint(min_score) is None:
        print("Threshold must be an integer from 0 to 100.", file=sys.stderr)
        return 2
    try:
        sarif = _report_name(sarif_out, ".sarif") if sarif_out else None
        markdown = _report_name(summary_out, ".md") if summary_out else None
        for path in (sarif, markdown):
            if path and os.path.lexists(path):
                raise ValueError("Report already exists")
        _check_runner_destination("GITHUB_STEP_SUMMARY")
        _check_runner_destination("GITHUB_OUTPUT")
        data = _fetch_json(query_url, headers=headers)
        if not isinstance(data, dict):
            raise ValueError("Invalid response shape")
        result = _ci_decision(data, mode_norm, min_score, target_url.strip())
        if sarif:
            src = _object(data.get("report", data.get("live_teaser", data)))
            _new_output(sarif, json.dumps(_sarif(result, SERVER_VERSION, src.get("findings")), indent=2) + "\n")
        points = str(result["score"]) if result["score"] is not None else "N/A"
        summary = (f"### MCPShield.dev / {mode_norm}\n\n"
                   f"Decision: {result['verdict']} | Coverage: {result['coverage']} | Score: {points}\n\n"
                   f"Measurement: {result['measurement_id']} | Client: {SERVER_VERSION}\n")
        if markdown:
            _new_output(markdown, summary)
        _append_runner("GITHUB_STEP_SUMMARY", summary)
        _append_runner("GITHUB_OUTPUT", "".join(
            f"{k.replace('_', '-')}={points if k == 'score' else result[k]}\n"
            for k in ("score", "verdict", "grade", "findings_count", "coverage", "measurement_id")))
        print(json.dumps(dict(result, target_url=target_url, client_version=SERVER_VERSION), indent=2))
        return 0 if result["passed"] else 1
    except (OSError, ValueError, RecursionError) as exc:
        print(f"MCPShield could not complete the run ({type(exc).__name__}).", file=sys.stderr)
        return 2



def main() -> None:
    parser = argparse.ArgumentParser(
        description="MCPShield STDIO-to-Streamable-HTTP MCP bridge, CLI & CI Security Gate (https://mcpshield.dev)"
    )
    parser.add_argument(
        "--endpoint",
        default=os.getenv("MCPSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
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
        help="Run CI security gate against a public MCP/A2A endpoint (exits non-zero unless the check is complete and approved)",
    )
    parser.add_argument(
        "--mode",
        choices=["mcp-sanitize", "audit", "tdqs", "full-cert", "oracle"],
        default="mcp-sanitize",
        help="Security gate scan mode (default: mcp-sanitize)",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="0-100 for scored modes (default 80). Omit for Oracle.",
    )
    parser.add_argument(
        "--sarif-out",
        metavar="PATH",
        help="New .sarif filename in the working directory",
    )
    parser.add_argument(
        "--summary-out",
        metavar="PATH",
        help="New .md filename in the working directory",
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
        if args.endpoint != DEFAULT_ENDPOINT:
            parser.error("Use https://mcpshield.dev/mcp for the MCPShield service")
        run_stdio_bridge(DEFAULT_ENDPOINT)


if __name__ == "__main__":
    main()
