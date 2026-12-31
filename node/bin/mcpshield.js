#!/usr/bin/env node
/**
 * MCPShield Zero-Dependency Node.js 18+ CLI & CI/CD Security Gate.
 * Get a Free API key (25 scans/day) or Pro ($19/mo, 5,000 scans/day): https://mcpshield.dev/pricing
 */
import fs from "node:fs";
import path from "node:path";

import {scanEndpoint, asSarif, getAccountStatus, DEFAULT_BASE_URL, VERSION} from "../index.js";

function printHelp() {
  console.log(`mcpshield ${VERSION} - Inspect metadata, conformance and observed changes for MCP and A2A endpoints.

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
    minScore: undefined,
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
    if (a === "--min-score" && argv[i + 1]) { const value = argv[++i]; opts.minScore = /^[0-9]+$/.test(value) ? Number(value) : NaN; continue; }
    if (a === "--sarif" && argv[i + 1]) { opts.sarif = argv[++i]; continue; }
    if (a === "--preview") { opts.preview = true; continue; }
    if (a === "--json") { opts.json = true; continue; }
    if (a.startsWith("-")) throw new Error("Unrecognized option or missing value");
    rest.push(a);
  }
  if (rest.length > (rest[0] === "account" ? 1 : 2)) throw new Error("Unexpected positional arguments");
  if (rest[0] === "account") opts.command = "account";
  else if (rest[0] === "scan") opts.command = "scan";
  else throw new Error("Choose scan or account");
  opts.url = rest[1] || "";
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) { console.log(`mcpshield ${VERSION}`); process.exit(0); }
  if (opts.help || !opts.command) { printHelp(); process.exit(opts.help ? 0 : 2); }

  if (opts.command === "account") {
    if (opts.preview || opts.sarif || opts.minScore !== undefined)
      throw new Error("Scan options do not apply to account requests");
    // The account API validates the key and service origin on every call.
    const body = await getAccountStatus({apiKey: opts.apiKey, baseUrl: opts.baseUrl});
    if (opts.json) console.log(JSON.stringify(body, null, 2));
    else {
      console.log(`MCPShield Account (${body.key_prefix || "mcps_..."})`);
      console.log(`  Plan  : ${body.tier} (${body.status})`);
      console.log(`  Today : ${body.used} / ${body.daily_limit} used (${body.remaining_scope==="key_upper_bound" ? "up to " : ""}${body.remaining} remaining)`);
    }
    process.exit(0);
  }

  if (opts.command !== "scan" || !opts.url) {
    printHelp();
    process.exit(2);
  }

  const usePreview = opts.preview || !opts.apiKey.trim();
  if (opts.sarif) {
    if (path.basename(opts.sarif) !== opts.sarif || !/^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,117}\.sarif$/.test(opts.sarif))
      throw new Error("Choose a new .sarif filename in the working directory");
    if (fs.lstatSync(opts.sarif, {throwIfNoEntry: false})) throw new Error("Choose a new report filename");
  }
  const result = await scanEndpoint(opts.url, opts);
  const {ok:passed, trustScore:score, grade, verdict, findingsCount, receipt, coverage, measurementId, mode} = result;
  let sarifWritten = null;
  if (opts.sarif) {
    fs.writeFileSync(opts.sarif, JSON.stringify(asSarif(result), null, 2) + "\n",
      {encoding: "utf8", mode: 0o600, flag: "wx"});
    sarifWritten = opts.sarif;
  }
  if (opts.json) {
    console.log(JSON.stringify({ok: passed, passed, target_url: result.targetUrl, mode, trust_score: score, grade,
      verdict, findings_count: findingsCount, min_score: result.minScore, complete:result.complete, coverage,
      execution_status:result.executionStatus, settlement_status:result.settlementStatus,
      measurement_id: measurementId, client_version: VERSION, sarif_file:sarifWritten, receipt}, null, 2));
  } else {
    console.log("  Coverage:", coverage, "| Measurement:", measurementId);
    console.log(`MCPShield [${passed ? "PASS" : "FAIL"}] ${opts.url.trim()}`);
    console.log(`  Verdict  : ${verdict}  |  Trust Score: ${score === null ? "N/A" : score + "/100"} (Grade ${grade})  |  Threshold: ${result.minScore === null ? "policy" : ">=" + result.minScore}`);
    console.log(`  Findings : ${findingsCount}  |  Mode: ${mode}`);
    if (receipt?.remaining_calls_today !== undefined) {
      console.log(`  Quota    : ${receipt.remaining_scope==="key_upper_bound" ? "up to " : ""}${receipt.remaining_calls_today} remaining today (plan: ${receipt.tier || "api"})`);
    }
    if (sarifWritten) console.log(`  SARIF    : ${sarifWritten}`);
    if (usePreview) console.log(upgradeBanner(DEFAULT_BASE_URL, "Preview requested. No API key sent."));
  }
  process.exit(passed ? 0 : 1);
}

main().catch((err) => {
  console.error(`MCPShield error: ${err?.message || err}`);
  process.exit(2);
});
