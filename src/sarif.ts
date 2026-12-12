import type { ScanResult } from "./types.js";

const SARIF_LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
} as const;

/**
 * Serialize PromptShield findings as SARIF 2.1.0 for GitHub Code Scanning / SIEM pipelines.
 */
export function toSarif(result: ScanResult, artifactUri = "prompt.txt", version = "1.0.0"): string {
  const uniqueRules = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const f of result.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.message },
      });
    }
  }

  const doc = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PromptShield",
            version,
            informationUri: "https://github.com/saon3r/promptshield",
            rules: [...uniqueRules.values()],
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: SARIF_LEVEL[f.severity],
          message: {
            text: `[${f.category}] ${f.message} (layer=${f.layer}, evidence="${f.evidence}")`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(doc, null, 2);
}
