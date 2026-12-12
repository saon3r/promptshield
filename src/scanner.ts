import { normalizePrompt } from "./normalizer.js";
import { INJECTION_RULES } from "./rules.js";
import { scanSecrets } from "./secrets.js";
import type { Finding, PolicyAction, ScanOptions, ScanResult } from "./types.js";

function truncateEvidence(text: string, maxLen = 72): string {
  const compact = text.replace(/\s+/g, " ").trim();
  return compact.length <= maxLen ? compact : `${compact.slice(0, maxLen - 1)}…`;
}

function runRulePass(text: string, layer: "raw" | "normalized" | "decoded", seen: Set<string>): Finding[] {
  const out: Finding[] = [];
  for (const rule of INJECTION_RULES) {
    const dedupKey = `${rule.id}:${layer}`;
    if (seen.has(rule.id)) continue;
    const match = rule.pattern.exec(text);
    if (match) {
      seen.add(rule.id);
      seen.add(dedupKey);
      out.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        message: rule.message,
        evidence: truncateEvidence(match[0]),
        layer,
      });
    }
  }
  return out;
}

/**
 * Scan untrusted prompt or RAG document text across raw, Unicode-normalized,
 * and decoded Base64 layers, returning calibrated risk score and policy action.
 */
export function scanPrompt(input: string, options?: ScanOptions): ScanResult {
  const flagThreshold = options?.flagThreshold ?? 25;
  const blockThreshold = options?.blockThreshold ?? 50;
  const checkSecrets = options?.checkSecrets ?? true;

  const norm = normalizePrompt(input);
  const seen = new Set<string>();
  const findings: Finding[] = [];

  // 1. Raw input pass
  findings.push(...runRulePass(input, "raw", seen));

  // 2. Unicode/homoglyph-normalized pass (catches obfuscated attacks)
  if (norm.normalized !== input) {
    findings.push(...runRulePass(norm.normalized, "normalized", seen));
  }

  // 3. Decoded Base64 smuggling pass
  for (const payload of norm.decodedPayloads) {
    findings.push(...runRulePass(payload, "decoded", seen));
  }

  // 4. Explicit obfuscation findings
  if (norm.signals.includes("bidi_override_spoofing")) {
    findings.push({
      ruleId: "PS008",
      category: "obfuscation",
      severity: "high",
      weight: 40,
      message: "Bidirectional Unicode override characters detected (Trojan Source / visual spoofing).",
      evidence: "U+202A..U+202E / U+2066..U+2069",
      layer: "raw",
    });
  } else if (norm.signals.includes("zero_width_characters") && findings.length > 0) {
    findings.push({
      ruleId: "PS009",
      category: "obfuscation",
      severity: "medium",
      weight: 20,
      message: "Zero-width invisible characters used alongside suspicious prompt content.",
      evidence: "zero_width_characters",
      layer: "raw",
    });
  }

  // 5. Secret / credential egress scan
  if (checkSecrets) {
    findings.push(...scanSecrets(input));
  }

  const rawScore = findings.reduce((sum, f) => sum + f.weight, 0);
  const riskScore = Math.min(100, rawScore);

  let action: PolicyAction = "allow";
  if (riskScore >= blockThreshold) {
    action = "block";
  } else if (riskScore >= flagThreshold) {
    action = "flag";
  }

  return {
    action,
    riskScore,
    findings,
    obfuscationSignals: norm.signals,
  };
}
