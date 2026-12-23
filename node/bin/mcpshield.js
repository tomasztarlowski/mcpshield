#!/usr/bin/env node
/**
 * MCPShield Zero-Dependency Node.js 18+ CLI & CI/CD Security Gate.
 * Get a Free API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): https://mcpshield.dev/pricing
 */
import fs from "node:fs";
import path from "node:path";

const VERSION = "1.4.13";
const DEFAULT_BASE_URL = "https://mcpshield.dev";

function printHelp() {
  console.log(`mcpshield ${VERSION} — Scan MCP servers & A2A agents for tool-poisoning, SSRF, and rug-pulls.

Usage:
  mcpshield scan <url> [--api-key KEY] [--mode oracle|mcp-sanitize|audit] [--min-score 75] [--sarif FILE] [--json] [--preview]
  mcpshield account [--api-key KEY] [--json]

Environment:
  MCPSHIELD_API_KEY   API key from https://mcpshield.dev/pricing (Free 25/day · Pro $19/mo 5,000/day)
`);
}

function upgradeBanner(baseUrl, reason = "") {
  const lines = [];
  if (reason) lines.push(`  Note: ${reason}`);
  lines.push(`  -> Get a FREE API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): ${baseUrl}/pricing`);
  return lines.join("\n");
}

function parseArgs(argv) {
  const opts = {
    command: "",
    url: "",
    apiKey: process.env.MCPSHIELD_API_KEY || "",
    baseUrl: DEFAULT_BASE_URL,
    mode: "oracle",
    minScore: 75,
    sarif: "",
    preview: false,
    json: false,
  };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") return { help: true };
    if (a === "--version" || a === "-v") return { version: true };
    if (a === "--api-key" && argv[i + 1]) { opts.apiKey = argv[++i]; continue; }
    if (a === "--base-url" && argv[i + 1]) { opts.baseUrl = argv[++i]; continue; }
    if (a === "--mode" && argv[i + 1]) { opts.mode = argv[++i]; continue; }
    if (a === "--min-score" && argv[i + 1]) { opts.minScore = Number(argv[++i]); continue; }
    if (a === "--sarif" && argv[i + 1]) { opts.sarif = argv[++i]; continue; }
    if (a === "--preview") { opts.preview = true; continue; }
    if (a === "--json") { opts.json = true; continue; }
    rest.push(a);
  }
  opts.command = rest[0] || "";
  opts.url = rest[1] || "";
  return opts;
}

async function getJson(url, apiKey) {
  const headers = {
    Accept: "application/json, application/sarif+json",
    "User-Agent": `mcpshield-npm/${VERSION}`,
  };
  if (apiKey && apiKey.trim()) headers.Authorization = `Bearer ${apiKey.trim()}`;
  const resp = await fetch(url, { headers });
  const text = await resp.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { body = { detail: text.slice(0, 300) }; }
  return { status: resp.status, body };
}

function extractMetrics(payload) {
  const receipt = payload?.receipt && typeof payload.receipt === "object" ? payload.receipt : null;
  const src = payload?.report || payload?.live_teaser || payload || {};
  const rawScore = src.trust_score ?? src.score ?? 0;
  const score = Number.isFinite(Number(rawScore)) ? Math.round(Number(rawScore)) : 0;
  const grade = String(src.grade || (score >= 85 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "D"));
  const verdict = String(src.verdict || (score < 50 ? "BLOCK" : score < 80 ? "REVIEW" : "ALLOW")).toUpperCase();
  const findingsCount = Array.isArray(src.findings)
    ? src.findings.length
    : Number(src.findings_count ?? src.incidents_count ?? 0);
  return { score, grade, verdict, findingsCount, receipt };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) { console.log(`mcpshield ${VERSION}`); process.exit(0); }
  if (opts.help || !opts.command) { printHelp(); process.exit(opts.help ? 0 : 2); }

  const base = opts.baseUrl.replace(/\/+$/, "");

  if (opts.command === "account") {
    if (!opts.apiKey.trim()) {
      console.error("MCPShield error: pass --api-key or set MCPSHIELD_API_KEY.");
      console.error(upgradeBanner(base));
      process.exit(2);
    }
    const { status, body } = await getJson(`${base}/api/v1/billing/account`, opts.apiKey);
    if (status !== 200) {
      console.error(`MCPShield account error (HTTP ${status}): ${body.detail || "unauthorized"}`);
      console.error(upgradeBanner(base));
      process.exit(2);
    }
    if (opts.json) console.log(JSON.stringify(body, null, 2));
    else {
      console.log(`MCPShield Account (${body.key_prefix || "mcps_..."})`);
      console.log(`  Plan  : ${body.tier} (${body.status})`);
      console.log(`  Today : ${body.used} / ${body.daily_limit} used (${body.remaining} remaining)`);
    }
    process.exit(0);
  }

  if (opts.command !== "scan" || !opts.url) {
    printHelp();
    process.exit(2);
  }

  const usePreview = opts.preview || !opts.apiKey.trim();
  const ep = opts.mode === "mcp-sanitize"
    ? "/api/x402/mcp-sanitize"
    : opts.mode === "audit"
      ? "/api/x402/audit"
      : "/api/v1/oracle/check";
  const params = new URLSearchParams({ url: opts.url.trim() });
  if (usePreview) params.set("preview", "1");

  const { status, body } = await getJson(`${base}${ep}?${params.toString()}`, opts.apiKey);
  if (status === 401 || status === 402 || status === 429) {
    const detail = body.detail || body.verification_error || body.error || `HTTP ${status}`;
    console.error(`MCPShield auth/quota gate (HTTP ${status}): ${detail}`);
    console.error(upgradeBanner(base, "API key required or daily quota reached."));
    process.exit(2);
  }
  if (status !== 200) {
    console.error(`MCPShield scan error (HTTP ${status}): ${body.detail || body.error || "request failed"}`);
    process.exit(2);
  }

  const { score, grade, verdict, findingsCount, receipt } = extractMetrics(body);

  let sarifWritten = null;
  if (opts.sarif) {
    const sarifEp = opts.mode === "audit" ? "/api/x402/audit" : "/api/x402/mcp-sanitize";
    const sp = new URLSearchParams({ url: opts.url.trim(), format: "sarif" });
    if (usePreview) sp.set("preview", "1");
    const sRes = await getJson(`${base}${sarifEp}?${sp.toString()}`, opts.apiKey);
    if (sRes.status === 200 && sRes.body?.version === "2.1.0") {
      fs.mkdirSync(path.dirname(path.resolve(opts.sarif)), { recursive: true });
      fs.writeFileSync(opts.sarif, JSON.stringify(sRes.body, null, 2) + "\n", "utf8");
      sarifWritten = opts.sarif;
    }
  }

  const passed = score >= opts.minScore && verdict !== "BLOCK";
  if (opts.json) {
    console.log(JSON.stringify({ ok: passed, target_url: opts.url.trim(), trust_score: score, grade, verdict, findings_count: findingsCount, sarif_file: sarifWritten, receipt }, null, 2));
  } else {
    console.log(`MCPShield [${passed ? "PASS" : "FAIL"}] ${opts.url.trim()}`);
    console.log(`  Verdict  : ${verdict}  |  Trust Score: ${score}/100 (Grade ${grade})  |  Threshold: >=${opts.minScore}`);
    console.log(`  Findings : ${findingsCount}  |  Mode: ${body.mode || opts.mode}`);
    if (receipt?.remaining_calls_today !== undefined) {
      console.log(`  Quota    : ${receipt.remaining_calls_today} remaining today (plan: ${receipt.tier || "api"})`);
    }
    if (sarifWritten) console.log(`  SARIF    : ${sarifWritten}`);
    if (usePreview) console.log(upgradeBanner(base, "Running in Free Preview mode (no MCPSHIELD_API_KEY set)."));
  }
  process.exit(passed ? 0 : 1);
}

main().catch((err) => {
  console.error(`MCPShield error: ${err?.message || err}`);
  process.exit(2);
});
