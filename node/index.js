/**
 * MCPShield Zero-Dependency ESM SDK for scanning MCP servers and A2A agents.
 * Docs & API keys: https://mcpshield.dev/cli
 */

export const VERSION = "1.4.13";
export const DEFAULT_BASE_URL = "https://mcpshield.dev";

/**
 * Scan a public MCP server or A2A agent URL via the MCPShield API.
 * @param {string} targetUrl Public https:// URL to scan.
 * @param {import('./index.d.ts').ScanOptions} [options]
 * @returns {Promise<import('./index.d.ts').ScanResult>}
 */
export async function scanEndpoint(targetUrl, options = {}) {
  const cleanUrl = String(targetUrl || "").trim();
  if (!cleanUrl) {
    throw new Error("targetUrl is required");
  }
  const baseUrl = String(options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = String(options.apiKey ?? process.env.MCPSHIELD_API_KEY ?? "").trim();
  const mode = options.mode || "oracle";
  const minScore = Number.isFinite(Number(options.minScore)) ? Number(options.minScore) : 75;
  const usePreview = Boolean(options.preview) || !apiKey;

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
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const resp = await fetch(`${baseUrl}${endpoint}?${params.toString()}`, { headers });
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

  const receipt = payload && typeof payload.receipt === "object" ? payload.receipt : null;
  const src = payload.report || payload.live_teaser || payload || {};
  const rawScore = src.trust_score ?? src.score ?? 0;
  const trustScore = Number.isFinite(Number(rawScore)) ? Math.round(Number(rawScore)) : 0;
  const grade = String(
    src.grade || (trustScore >= 85 ? "A" : trustScore >= 75 ? "B" : trustScore >= 60 ? "C" : "D")
  );
  const verdict = String(
    src.verdict || (trustScore < 50 ? "BLOCK" : trustScore < 80 ? "REVIEW" : "ALLOW")
  ).toUpperCase();
  const findingsCount = Array.isArray(src.findings)
    ? src.findings.length
    : Number(src.findings_count ?? src.incidents_count ?? 0);
  const ok = trustScore >= minScore && verdict !== "BLOCK";

  return {
    ok,
    targetUrl: cleanUrl,
    mode: String(payload.mode || mode),
    trustScore,
    grade,
    verdict,
    findingsCount,
    minScore,
    receipt,
    raw: payload,
  };
}

/**
 * Retrieve MCPShield API key plan tier and remaining daily quota.
 * @param {{ apiKey?: string; baseUrl?: string }} [options]
 * @returns {Promise<import('./index.d.ts').AccountStatus>}
 */
export async function getAccountStatus(options = {}) {
  const baseUrl = String(options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const apiKey = String(options.apiKey ?? process.env.MCPSHIELD_API_KEY ?? "").trim();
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
