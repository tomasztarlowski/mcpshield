/**
 * MCPShield Zero-Dependency ESM SDK for scanning MCP servers and A2A agents.
 * Docs & API keys: https://mcpshield.dev/cli
 */

import { randomBytes } from "node:crypto";

export const VERSION = "1.4.21";
export const DEFAULT_BASE_URL = "https://mcpshield.dev";

const object = value => value && typeof value === "object" && !Array.isArray(value) ? value : {};
const count = n => Number.isInteger(n) && n > 0 && n <= 100000;
const label = (v, fallback) => typeof v === "string" && /^[A-Z0-9_+/-]{1,64}$/.test(v) ? v : fallback;

function completeEnvelope(doc) {
  return (!("ok" in doc) || doc.ok === true) && !doc.error
    && (!("isError" in doc) || doc.isError === false) && !doc.payment_required
    && (!("success" in doc) || doc.success === true) && (!("review_complete" in doc) || doc.review_complete === true)
    && (!("execution_status" in doc) || ["completed", "preview"].includes(doc.execution_status))
    && !(Array.isArray(doc.incomplete_modules) ? doc.incomplete_modules.length : doc.incomplete_modules)
    && !doc.incomplete && (!("checks_run" in doc) || count(doc.checks_run))
    && (!("coverage" in doc) || ["COMPLETE", "OBSERVED"].includes(doc.coverage))
    && (!("probed" in doc) || doc.probed === true)
    && (!("mode" in doc) || ["free_preview", "paid_oracle_verified", "paid_x402_mcp_sanitizer",
        "paid_x402_security_audit", "paid_x402_tdqs_optimizer", "paid_x402_full_certification"].includes(doc.mode))
    && (!("status" in doc) || ["completed", "COMPLETED", "ok", "OK"].includes(doc.status));
}

// Consistency of evidence on a TLS response. This is separate from verifying a downloaded signature.
function policyEvidence(data, src) {
  const live = object(src.live_canary);
  const signed = object(data.attestation);
  const basis = src.decision_basis;
  const {signatures} = signed;
  const shared = ["scope","verdict","coverage","decision_basis","method_version",
                  "target_canon","checked_at_iso","measurement_sha256","reference_sha256"];
  return data.mode === "paid_oracle_verified" && src === data.report && data.execution_status === "completed"
    && ["quota","verified"].includes(data.settlement_status)
    && src.schema_version === 2 && src.scope === "automatic_use_policy" && src.method_version === "2026-12-30.1"
    && src.coverage === "COMPLETE" && src.trust_score === null && src.grade === "N/A"
    && [data,src,signed].every(row => ["trust_score","score"].every(k => !(k in row) || row[k] === null))
    && [src.reference_sha256,src.measurement_sha256].every(h => typeof h === "string" && /^[0-9a-f]{64}$/.test(h))
    && shared.every(k => src[k] && signed[k] === src[k] && (!(k in data) || data[k] === src[k]))
    && Array.isArray(signatures) && signatures.length === 1
    && ["signature","protected"].every(k => typeof object(signatures[0])[k] === "string" && signatures[0][k])
    && live.review_complete === true && live.reachable === true && live.combined_sha256 === src.measurement_sha256
    && live.reference_sha256 === src.reference_sha256 && live.target_canon === src.target_canon
    && ((src.verdict === "BLOCK" && basis === "PROTECTIVE_HOLD")
        || (src.verdict === "REVIEW" && ["FIRST_OBSERVATION","CHECK_CONTEXT","NOT_COMPARABLE"].includes(basis))
        || (src.verdict === "ALLOW" && live.has_comparison === true && live.comparison_started === false
            && live.sla_degraded === false && !live.expected_sha256_mismatch
            && !(Array.isArray(live.poisoning_findings) ? live.poisoning_findings.length : live.poisoning_findings)
            && ((basis === "UNCHANGED" && live.drifted === false && live.verdict === "STABLE")
                || (basis === "EDITORIAL_ONLY" && live.drifted === true && live.verdict === "DRIFT_DETECTED"
                    && live.change_class === "EDITORIAL"))));
}

function endpointKey(value, canonical = false) {
  if (typeof value !== "string" || value.length > 1600 || /[\u0000-\u0020\\?#@]/.test(value)) return null;
  const parts = /^(https?):\/\/([^/]+)(\/.*)?$/.exec(value);
  if (!parts) return null;
  try {
    const u = new URL(value);
    if (!u.hostname || u.port === "0") return null;
    let path = parts[3] || "";
    if (canonical) path = path.replace(/\/(?:\.well-known\/(?:agent-card|agents?)\.json|a2a\/rpc)$/i, "");
    return JSON.stringify([u.protocol,u.hostname.replace(/\.+$/,""),u.port,path.replace(/\/+$/,"")]);
  } catch {
    return null;
  }
}

function matchesRequested(payload, src, requested) {
  for (const row of [payload,src,object(payload.attestation),object(src.live_canary)]) {
    for (const field of ["target_canon","target_url"]) {
      if (!(field in row)) continue;
      const key = endpointKey(requested,field === "target_canon");
      if (!key || key !== endpointKey(row[field])) return false;
    }
  }
  return true;
}

function evaluate(payload, mode, minScore, requested) {
  const src = object("report" in payload ? payload.report : "live_teaser" in payload ? payload.live_teaser : payload);
  const score = "trust_score" in src ? src.trust_score : src.score;
  let verdict = label(src.verdict, "UNVERIFIED_ENDPOINT");
  let coverage = label(src.coverage, "NO_DATA");
  const expected = {oracle:"ALLOW","mcp-sanitize":"SAFE",audit:"PASS_SECURITY_GATE"}[mode];
  const modern = mode === "oracle" && [payload,src].some(row =>
    ["scope","decision_basis","schema_version","method_version","live_canary"].some(k => k in row));
  if (minScore === undefined) minScore = modern ? null : 75;
  const measured = modern ? policyEvidence(payload, src) : Number.isInteger(score) && score >= 0 && score <= 100
    && [src, payload].every(row => ["trust_score","score"].every(k => !(k in row) || row[k] === score));
  const complete = matchesRequested(payload, src, requested) && completeEnvelope(payload) && completeEnvelope(src)
    && coverage === (mode === "audit" ? "OBSERVED" : "COMPLETE")
    && measured
    && (mode !== "mcp-sanitize" || count(src.tools_scanned))
    && !("report" in payload && "live_teaser" in payload)
    && (!("verdict" in payload) || payload.verdict === verdict);
  if (!complete) {
    if (["COMPLETE", "OBSERVED"].includes(coverage)) coverage = "INCOMPLETE";
    if (["ALLOW","PASS","SAFE","PASS_SECURITY_GATE"].includes(verdict)) verdict = "UNVERIFIED_ENDPOINT";
  }
  const total = "findings_count" in src ? src.findings_count : src.incidents_count;
  const findingsCount = Array.isArray(src.findings) ? src.findings.length :
    (Number.isInteger(total) && total >= 0 && total <= 1000000 ? total : 0);
  const grade = !complete ? "N/A" : label(src.grade, score >= 85 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "D");
  const executionStatus = ["completed","preview","payment_required","offer_only","incomplete","error"]
    .includes(payload.execution_status) ? payload.execution_status : "unknown";
  const settlementStatus = ["quota","verified","simulation","none"]
    .includes(payload.settlement_status) ? payload.settlement_status : "unknown";
  return {executionStatus, settlementStatus, ok: complete && verdict === expected && (modern ? minScore === null : score >= minScore),
    trustScore:complete ? score : null, grade, verdict, findingsCount, complete, coverage, mode,
    clientVersion: VERSION, measurementId:randomBytes(16).toString("hex"), minScore};
}

export function asSarif(result) {
  const {ok,trustScore,verdict,grade,coverage,complete,mode,measurementId,minScore,findingsCount,raw} = result;
  const properties = {passed:ok,score:trustScore,grade,verdict,coverage,complete,mode,measurement_id:measurementId,
    min_score:minScore,findings_count:findingsCount,client_version:VERSION,
    execution_status: result.executionStatus, settlement_status: result.settlementStatus};
  const source = object("report" in raw ? raw.report : "live_teaser" in raw ? raw.live_teaser : raw);
  const results = (Array.isArray(source.findings) ? source.findings : []).map(value=>{
    const f = object(value);
    const ruleId = label(f.rule_id || f.rule || f.code, "MCPSHIELD_FINDING");
    return {ruleId,level:"warning",message:{text:"Check the reported metadata signal: "+ruleId}};
  });
  if (!ok) results.push({ruleId:"MCPSHIELD_GATE",level:"error",message:{text:"No approval: "+verdict+" / "+coverage}});
  return {$schema:"https://json.schemastore.org/sarif-2.1.0.json",version:"2.1.0",runs:[{
    tool:{driver:{name:"MCPShield.dev",version:VERSION}},properties,invocations:[{executionSuccessful:complete}],results}]};
}



/**
 * Scan a public MCP server or A2A agent URL via the MCPShield API.
 * @param {string} targetUrl Public https:// URL to scan.
 * @param {import('./index.d.ts').ScanOptions} [options]
 * @returns {Promise<import('./index.d.ts').ScanResult>}
 */
export async function scanEndpoint(targetUrl, options = {}) {
  const cleanUrl = String(targetUrl || "").trim();
  if (!endpointKey(cleanUrl)) {
    throw new Error("Use a public HTTP(S) URL without credentials, query or fragment.");
  }
  const baseUrl = String(options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = String(options.apiKey ?? process.env.MCPSHIELD_API_KEY ?? "").trim();
  const mode = options.mode || "oracle";
  const minScore = options.minScore;
  if (!["mcp-sanitize","oracle","audit"].includes(mode) || (minScore !== undefined && (!Number.isInteger(minScore) || minScore < 0 || minScore > 100)))
    throw new Error("Invalid mode or threshold (expected an integer from 0 to 100)");
  const usePreview = Boolean(options.preview) || !apiKey;
  if (!usePreview && baseUrl !== DEFAULT_BASE_URL) throw new Error("API keys require https://mcpshield.dev");

  const endpoint =
    mode === "mcp-sanitize"
      ? "/api/x402/mcp-sanitize"
      : mode === "audit"
        ? "/api/x402/audit"
        : "/api/v1/oracle/check";

  const params = new URLSearchParams({ url: cleanUrl });
  if (usePreview) params.set("preview", "1");

  const headers = {
    Accept: "application/json",
    "User-Agent": `mcpshield-dev/${VERSION}`,
  };
  if (!usePreview && apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const resp = await fetch(`${baseUrl}${endpoint}?${params.toString()}`, { headers, redirect: "error", signal: AbortSignal.timeout(25000) });
  const text = await resp.text();
  let payload = {};
  try {
    payload = text ? JSON.parse(text) : {};
  } catch {
    payload = { detail: text.slice(0, 300) };
  }

  if (!resp.ok) {
    const err = new Error(
      String(payload.detail || payload.verification_error || payload.error || `HTTP ${resp.status}`)
    );
    err.status = resp.status;
    err.payload = payload;
    throw err;
  }

  if (object(payload) !== payload || resp.status !== 200) throw new Error("Invalid scan response");
  const receipt = payload.receipt && typeof payload.receipt === "object" ? payload.receipt : null;
  return {...evaluate(payload, mode, minScore, cleanUrl), targetUrl: cleanUrl, receipt, raw: payload};
}

/**
 * Retrieve MCPShield API key plan tier and remaining daily quota.
 * @param {{ apiKey?: string; baseUrl?: string }} [options]
 * @returns {Promise<import('./index.d.ts').AccountStatus>}
 */
export async function getAccountStatus(options = {}) {
  const baseUrl = String(options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = String(options.apiKey ?? process.env.MCPSHIELD_API_KEY ?? "").trim();
  if (baseUrl !== DEFAULT_BASE_URL) throw new Error("Account queries require https://mcpshield.dev");
  if (!apiKey) {
    throw new Error("apiKey or MCPSHIELD_API_KEY is required");
  }
  const resp = await fetch(`${baseUrl}/api/v1/billing/account`, {
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${apiKey}`,
      "User-Agent": `mcpshield-dev/${VERSION}`,
    },
  });
  const body = await resp.json();
  if (!resp.ok) {
    const err = new Error(String(body.detail || `HTTP ${resp.status}`));
    err.status = resp.status;
    throw err;
  }
  return body;
}
