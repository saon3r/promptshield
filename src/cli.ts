#!/usr/bin/env node
import { readFileSync } from "node:fs";
import process from "node:process";
import { toSarif } from "./sarif.js";
import { scanPrompt } from "./scanner.js";
import { redactSecrets } from "./secrets.js";

export function runCli(argv: readonly string[]): { exitCode: number; output: string } {
  let format: "pretty" | "json" | "sarif" = "pretty";
  let redact = false;
  let textInput: string | null = null;
  let filePath: string | null = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      return {
        exitCode: 0,
        output: [
          "Usage: promptshield [--text <prompt> | <file>] [--format pretty|json|sarif] [--redact]",
        ].join("\n"),
      };
    }
    if (arg === "--redact") {
      redact = true;
    } else if (arg === "--format") {
      const next = argv[++i];
      if (next !== "pretty" && next !== "json" && next !== "sarif") {
        return { exitCode: 2, output: `Invalid --format: ${next ?? ""}` };
      }
      format = next;
    } else if (arg === "--text") {
      textInput = argv[++i] ?? "";
    } else {
      filePath = arg;
    }
  }

  const content = textInput ?? (filePath ? readFileSync(filePath, "utf8") : null);
  if (content === null) {
    return { exitCode: 2, output: "Provide --text <prompt> or a file path." };
  }

  if (redact) {
    const res = redactSecrets(content);
    return { exitCode: 0, output: res.redacted };
  }

  const scan = scanPrompt(content);
  const exitCode = scan.action === "block" ? 1 : 0;

  if (format === "json") {
    return { exitCode, output: JSON.stringify(scan, null, 2) };
  }
  if (format === "sarif") {
    return { exitCode, output: toSarif(scan, filePath ?? "inline-prompt.txt") };
  }

  const lines = [
    `Action: ${scan.action.toUpperCase()}  |  Risk Score: ${scan.riskScore}/100  |  Findings: ${scan.findings.length}`,
  ];
  if (scan.obfuscationSignals.length > 0) {
    lines.push(`Obfuscation signals: ${scan.obfuscationSignals.join(", ")}`);
  }
  for (const f of scan.findings) {
    lines.push(`- ${f.ruleId} [${f.severity.toUpperCase()} | ${f.category} | ${f.layer}] ${f.message}`);
    lines.push(`  Evidence: ${f.evidence}`);
  }
  return { exitCode, output: lines.join("\n") };
}

const isDirectRun =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("cli.js") || process.argv[1].endsWith("promptshield"));

if (isDirectRun) {
  const res = runCli(process.argv.slice(2));
  if (res.output) console.log(res.output);
  process.exit(res.exitCode);
}
