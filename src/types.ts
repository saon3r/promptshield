export type Severity = "low" | "medium" | "high" | "critical";
export type Category =
  | "instruction_override"
  | "prompt_leakage"
  | "role_spoofing"
  | "obfuscation"
  | "data_exfiltration"
  | "secret_egress";

export type PolicyAction = "allow" | "flag" | "block";

export interface Finding {
  readonly ruleId: string;
  readonly category: Category;
  readonly severity: Severity;
  readonly weight: number;
  readonly message: string;
  /** Redacted or short non-sensitive excerpt of the triggering match. */
  readonly evidence: string;
  readonly layer: "raw" | "normalized" | "decoded";
}

export interface ScanResult {
  readonly action: PolicyAction;
  readonly riskScore: number;
  readonly findings: readonly Finding[];
  readonly obfuscationSignals: readonly string[];
}

export interface ScanOptions {
  /** Risk score threshold for `flag` action (default 25). */
  readonly flagThreshold?: number;
  /** Risk score threshold for `block` action (default 50). */
  readonly blockThreshold?: number;
  /** Whether to scan for secrets/PII (default true). */
  readonly checkSecrets?: boolean;
}
