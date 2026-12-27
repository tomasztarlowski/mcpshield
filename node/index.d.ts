export declare const VERSION: string;
export declare const DEFAULT_BASE_URL: string;

export type ScanMode = "oracle" | "mcp-sanitize" | "audit";
export type Verdict = "ALLOW" | "REVIEW" | "BLOCK";

export interface ScanOptions {
  /** MCPShield API key (`mcps_...`). Defaults to `process.env.MCPSHIELD_API_KEY`. */
  apiKey?: string;
  /** Custom API base URL. Defaults to `https://mcpshield.dev`. */
  baseUrl?: string;
  /** Scan engine mode. Defaults to `"oracle"`. */
  mode?: ScanMode;
  /** Minimum passing trust score (0-100). Defaults to `75`. */
  minScore?: number;
  /** Force free preview mode without consuming daily API quota. */
  preview?: boolean;
}

export interface ScanReceipt {
  tier?: string;
  remaining_calls_today?: number;
  daily_limit?: number;
  remaining_scope?: "key" | "key_upper_bound";
  quota_scope?: "key" | "declared_address";
  [key: string]: unknown;
}

export interface ScanResult {
  ok: boolean;
  targetUrl: string;
  mode: string;
  trustScore: number | null;
  complete: boolean;
  coverage: string;
  measurementId: string;
  clientVersion: string;
  executionStatus: "completed" | "preview" | "incomplete" | "payment_required" | "offer_only" | "error" | "unknown";
  settlementStatus: "quota" | "verified" | "simulation" | "none" | "unknown";
  grade: string;
  verdict: Verdict | string;
  findingsCount: number;
  minScore: number;
  receipt: ScanReceipt | null;
  raw: Record<string, unknown>;
}

export interface AccountStatus {
  tier: string;
  key_prefix: string;
  active: number;
  daily_limit: number;
  total_calls: number;
  used: number;
  remaining: number;
  remaining_scope?: "key" | "key_upper_bound";
  quota_scope?: "key" | "declared_address";
  status: string;
}

export declare function asSarif(result: ScanResult): Record<string, unknown>;

export declare function scanEndpoint(
  targetUrl: string,
  options?: ScanOptions
): Promise<ScanResult>;

export declare function getAccountStatus(options?: {
  apiKey?: string;
  baseUrl?: string;
}): Promise<AccountStatus>;
