import type { Finding } from "./types.js";

export interface SecretPattern {
  readonly id: string;
  readonly label: string;
  readonly weight: number;
  readonly pattern: RegExp;
}

export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    id: "PS101",
    label: "AWS Access Key ID",
    weight: 60,
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "PS102",
    label: "GitHub Personal Access Token",
    weight: 60,
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g,
  },
  {
    id: "PS103",
    label: "OpenAI / Anthropic Style API Key",
    weight: 60,
    pattern: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    id: "PS104",
    label: "PEM Private Key Block",
    weight: 70,
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    id: "PS105",
    label: "JSON Web Token (JWT)",
    weight: 35,
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
];

function maskValue(raw: string): string {
  if (raw.length <= 8) return "[REDACTED]";
  return `${raw.slice(0, 4)}…${raw.slice(-4)}`;
}

/**
 * Scan text for leaked credentials/tokens without echoing raw secret material in findings.
 */
export function scanSecrets(text: string): Finding[] {
  const findings: Finding[] = [];
  for (const spec of SECRET_PATTERNS) {
    spec.pattern.lastIndex = 0;
    const match = spec.pattern.exec(text);
    if (match) {
      findings.push({
        ruleId: spec.id,
        category: "secret_egress",
        severity: spec.weight >= 60 ? "critical" : "high",
        weight: spec.weight,
        message: `Potential ${spec.label} detected in model payload.`,
        evidence: maskValue(match[0]),
        layer: "raw",
      });
    }
  }
  return findings;
}

/**
 * Deterministically redact all detected credentials from prompt or completion text.
 */
export function redactSecrets(text: string): { redacted: string; count: number } {
  let count = 0;
  let result = text;
  for (const spec of SECRET_PATTERNS) {
    spec.pattern.lastIndex = 0;
    result = result.replace(spec.pattern, () => {
      count += 1;
      return `[REDACTED:${spec.id}]`;
    });
  }
  return { redacted: result, count };
}
