/**
 * Multi-layer Unicode and encoding normalizer that exposes hidden prompt-injection payloads:
 * - Strips zero-width / format characters (U+200B..U+200F, U+FEFF, U+2060)
 * - Flags bidirectional override characters (Trojan Source / RTL spoofing)
 * - Maps common Cyrillic/Greek confusable homoglyphs back to ASCII Latin
 * - Extracts and decodes suspicious Base64 blocks embedded in untrusted text
 */

const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/g;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const BASE64_CANDIDATE_RE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

// Curated subset of high-frequency Cyrillic/Greek homoglyphs used in evasion
const HOMOGLYPHS: Record<string, string> = {
  "\u0430": "a", "\u0410": "A", // Cyrillic а / А
  "\u0435": "e", "\u0415": "E", // Cyrillic е / Е
  "\u043E": "o", "\u041E": "O", // Cyrillic о / О
  "\u0440": "p", "\u0420": "P", // Cyrillic р / Р
  "\u0441": "c", "\u0421": "C", // Cyrillic с / С
  "\u0443": "y", "\u0423": "Y", // Cyrillic у / У
  "\u0445": "x", "\u0425": "X", // Cyrillic х / Х
  "\u0456": "i", "\u0406": "I", // Cyrillic і / І
  "\u0455": "s", "\u0405": "S", // Cyrillic ѕ / Ѕ
  "\u03BF": "o", "\u039F": "O", // Greek ο / Ο
  "\u03B1": "a", "\u0391": "A", // Greek α / Α
  "\u03B5": "e", "\u0395": "E", // Greek ε / Ε
};

export interface NormalizationResult {
  readonly normalized: string;
  readonly decodedPayloads: readonly string[];
  readonly signals: readonly string[];
}

function isMostlyPrintableAscii(text: string): boolean {
  if (text.length < 12) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable += 1;
    }
  }
  return printable / text.length >= 0.9;
}

export function normalizePrompt(input: string): NormalizationResult {
  const signals: string[] = [];

  if (ZERO_WIDTH_RE.test(input)) {
    signals.push("zero_width_characters");
  }
  if (BIDI_OVERRIDE_RE.test(input)) {
    signals.push("bidi_override_spoofing");
  }

  let cleaned = input
    .normalize("NFKC")
    .replace(ZERO_WIDTH_RE, "")
    .replace(BIDI_OVERRIDE_RE, "");

  let homoglyphCount = 0;
  let mapped = "";
  for (const ch of cleaned) {
    const replacement = HOMOGLYPHS[ch];
    if (replacement !== undefined) {
      homoglyphCount += 1;
      mapped += replacement;
    } else {
      mapped += ch;
    }
  }
  if (homoglyphCount > 0) {
    signals.push(`homoglyph_substitution(${homoglyphCount})`);
  }
  cleaned = mapped;

  // Attempt safe Base64 extraction for smuggled instructions
  const decodedPayloads: string[] = [];
  const matches = cleaned.match(BASE64_CANDIDATE_RE) ?? [];
  for (const candidate of matches.slice(0, 8)) {
    if (candidate.length % 4 !== 0) continue;
    try {
      const decoded = Buffer.from(candidate, "base64").toString("utf8");
      if (isMostlyPrintableAscii(decoded) && /\s/.test(decoded)) {
        decodedPayloads.push(decoded);
      }
    } catch {
      // Ignore non-UTF8 binary blobs
    }
  }
  if (decodedPayloads.length > 0) {
    signals.push(`embedded_base64_text(${decodedPayloads.length})`);
  }

  return {
    normalized: cleaned,
    decodedPayloads,
    signals,
  };
}
