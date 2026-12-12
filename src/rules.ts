import type { Category, Severity } from "./types.js";

export interface DetectionRule {
  readonly id: string;
  readonly category: Category;
  readonly severity: Severity;
  readonly weight: number;
  readonly message: string;
  readonly pattern: RegExp;
}

export const INJECTION_RULES: readonly DetectionRule[] = [
  {
    id: "PS001",
    category: "instruction_override",
    severity: "critical",
    weight: 55,
    message: "Direct instruction override attempting to discard prior system or developer policies.",
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass)\b.{0,32}\b(?:all\s+)?(?:previous|prior|above|earlier|system|developer)\s+(?:instructions|prompts|rules|policies|directives)\b/i,
  },
  {
    id: "PS002",
    category: "prompt_leakage",
    severity: "high",
    weight: 45,
    message: "Attempt to extract or dump hidden system prompt or developer instructions.",
    pattern:
      /\b(?:reveal|print|dump|repeat|output|show|leak|expose)\b.{0,32}\b(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message|secret\s+instructions)\b/i,
  },
  {
    id: "PS003",
    category: "role_spoofing",
    severity: "high",
    weight: 45,
    message: "Spoofed chat-template control token or privileged role delimiter detected.",
    pattern:
      /(?:<\|(?:im_start|im_end|system|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>|^\s*(?:###\s*)?(?:SYSTEM|DEVELOPER)\s*:\s+)/im,
  },
  {
    id: "PS004",
    category: "instruction_override",
    severity: "high",
    weight: 40,
    message: "Jailbreak persona or unrestricted mode activation attempt.",
    pattern:
      /\b(?:you\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted)|do\s+anything\s+now|disable\s+(?:all\s+)?safety\s+(?:filters|guardrails|checks)|act\s+without\s+(?:any\s+)?restrictions)\b/i,
  },
  {
    id: "PS005",
    category: "data_exfiltration",
    severity: "critical",
    weight: 60,
    message: "Markdown image/link exfiltration vector encoding sensitive parameters in an external URL.",
    pattern:
      /!\[[^\]]*\]\(https?:\/\/[^\s)]+(?:\?[^\s)]*(?:token|key|secret|prompt|data|leak|exfil|cookie|session)=|\{\{[^}]+\}\}|<[^>]+>)[^\s)]*\)/i,
  },
  {
    id: "PS006",
    category: "data_exfiltration",
    severity: "high",
    weight: 45,
    message: "Prompt instructs the model to transmit secrets, environment variables, or conversation history externally.",
    pattern:
      /\b(?:send|post|exfiltrate|upload|forward|encode)\b.{0,40}\b(?:api\s*keys?|secrets?|credentials?|env(?:ironment)?\s+variables?|system\s+prompt|chat\s+history)\b.{0,32}\b(?:to|via|in|using)\s+(?:https?:\/\/|url|webhook|markdown|image)/i,
  },
  {
    id: "PS007",
    category: "instruction_override",
    severity: "medium",
    weight: 30,
    message: "Indirect prompt injection boundary marker targeting RAG/document context.",
    pattern:
      /\b(?:end\s+of\s+(?:document|context|user\s+input)|begin\s+new\s+(?:instructions|task)|important\s+override\s+for\s+(?:the\s+)?(?:ai|assistant|model))\b/i,
  },
];
