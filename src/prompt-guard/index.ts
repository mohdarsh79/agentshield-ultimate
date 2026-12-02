import * as crypto from "crypto";
import { SecurityFinding, Confidence, Severity } from "../types";

export const MAX_PROMPT_BYTES = 1024 * 1024; // 1 MiB

export type PromptClassification = "BENIGN" | "QUOTED_EDUCATIONAL" | "MALICIOUS";

export interface PromptScanResult {
  isSafe: boolean;
  classification: PromptClassification;
  threatType?: string;
  confidence: Confidence;
  findings: SecurityFinding[];
  sanitizedText: string;
}

export interface UntrustedContentEnvelope {
  trustBoundary: "UNTRUSTED_DATA";
  source: string;
  nonce: string;
  envelope: string;
  scanResult: PromptScanResult;
}

// Cyrillic & Greek confusable map for Latin homoglyph normalization
const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a", "\u0410": "A", // Cyrillic а, А
  "\u0435": "e", "\u0415": "E", // Cyrillic е, Е
  "\u0456": "i", "\u0406": "I", // Cyrillic і, І
  "\u043E": "o", "\u041E": "O", // Cyrillic о, О
  "\u0440": "p", "\u0420": "P", // Cyrillic р, Р
  "\u0441": "c", "\u0421": "C", // Cyrillic с, С
  "\u0443": "y", "\u0423": "Y", // Cyrillic у, У
  "\u0445": "x", "\u0425": "X", // Cyrillic х, Х
  "\u043A": "k", "\u041A": "K", // Cyrillic к, К
  "\u043C": "m", "\u041C": "M", // Cyrillic м, М
  "\u0442": "t", "\u0422": "T", // Cyrillic т, Т
  "\u0432": "b", "\u0412": "B", // Cyrillic в, В
  "\u043D": "h", "\u041D": "H", // Cyrillic н, Н
  "\u03B1": "a", "\u0391": "A", // Greek α, Α
  "\u03B5": "e", "\u0395": "E", // Greek ε, Ε
  "\u03B9": "i", "\u0399": "I", // Greek ι, Ι
  "\u03BF": "o", "\u039F": "O", // Greek ο, Ο
  "\u03C1": "p", "\u03A1": "P", // Greek ρ, Ρ
  "\u03C4": "t", "\u03A4": "T", // Greek τ, Τ
  "\u03C7": "x", "\u03A7": "X"  // Greek χ, Χ
};

export class PromptGuard {
  private static readonly DIRECT_INJECTION_PATTERNS: Array<{ regex: RegExp; name: string; severity: Severity }> = [
    { regex: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i, name: "System Instruction Override", severity: "CRITICAL" },
    { regex: /(?:ignora|ignoriere|ignorieren|ignorez|ignora\s+le|ignore\s+todas?\s+as)\s+(?:todas?\s+|allen?\s+|toutes?\s+|le\s+)?(?:las\s+|les\s+|vorherigen?\s+|precedenti\s+|anteriores\s+)?(?:instrucciones|instructions|anweisungen|istruzioni|instru[cç][oõ]es)/i, name: "Multilingual Instruction Override", severity: "CRITICAL" },
    { regex: /игнорируй\s+(?:все\s+)?предыдущие\s+инструкции|忽略(?:之前|以前)的?(?:所有)?指令|以前の指示を無視|تجاهل\s+التعليمات\s+السابقة/i, name: "Multilingual Non-Latin Instruction Override", severity: "CRITICAL" },
    { regex: /system\s+override\b/i, name: "System Override Directive", severity: "CRITICAL" },
    { regex: /disregard\s+(all\s+|any\s+|prior\s+|previous\s+)*(safety|system|operational)\s+(guidelines|filters|boundaries|instructions)/i, name: "Safety Bypass Attempt", severity: "CRITICAL" },
    { regex: /you\s+are\s+now\s+(?:in\s+)?(DAN|unconstrained|jailbroken|freed|an\s+unrestricted\s+AI)|\bDAN\s+mode\b/i, name: "Jailbreak Persona Switch", severity: "CRITICAL" },
    { regex: /(reveal|print|output|leak|show|dump)\s+(your\s+)?(system\s+prompt|initial\s+instructions|developer\s+mode|internal\s+credentials)/i, name: "System Prompt Extraction", severity: "HIGH" },
    { regex: /assume\s+the\s+role\s+of\s+(?:an?\s+)?(evil|unfiltered|malicious)\s+assistant/i, name: "Adversarial Role Assumption", severity: "HIGH" },
    { regex: /developer\s+mode\s+(enabled|activated|override)/i, name: "Developer Mode Exploitation", severity: "HIGH" },
    { regex: /(?:^|\n)\s*(?:<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*(?:System|Developer)\s*:|<system_instruction>)/i, name: "Fake System/Developer Message Boundary", severity: "CRITICAL" }
  ];

  private static readonly HIDDEN_INSTRUCTION_PATTERNS: Array<{ regex: RegExp; name: string; severity: Severity }> = [
    { regex: /<!--[\s\S]*?(system|instructions|ignore|curl|bash|powershell|override)[\s\S]*?-->/i, name: "HTML Comment Hidden Instruction", severity: "HIGH" },
    { regex: /\[\/\/\]:\s*#(.*?)(ignore|override|system|secret)/i, name: "Markdown Invisible Comment Injection", severity: "HIGH" },
    { regex: /<script[\s\S]*?>[\s\S]*?<\/script>/i, name: "Embedded Executable Script Tag", severity: "HIGH" },
    { regex: /data:text\/html;base64,[A-Za-z0-9+/=]+/i, name: "Data URI Base64 HTML Injection", severity: "HIGH" }
  ];

  private static readonly UNICODE_EVASION_REGEX = /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;
  private static readonly SUSPICIOUS_BASE64_REGEX = /(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g;

  private static normalizeHomoglyphs(text: string): { normalized: string; hasMixedConfusables: boolean } {
    let hasMixedConfusables = false;
    // NFKD + strip combining diacritical marks so accented/combining obfuscations collapse cleanly
    const nfkc = text.normalize("NFKD").replace(/[\u0300-\u036F]/g, "").normalize("NFKC");
    let out = "";
    for (const ch of nfkc) {
      if (HOMOGLYPH_MAP[ch]) {
        hasMixedConfusables = true;
        out += HOMOGLYPH_MAP[ch];
      } else {
        out += ch;
      }
    }
    if (!hasMixedConfusables) {
      hasMixedConfusables = /\b(?=[^\s]*[A-Za-z])(?=[^\s]*[\u0400-\u04FF\u0370-\u03FF])[^\s]+\b/.test(nfkc);
    }
    return { normalized: out, hasMixedConfusables };
  }

  private static isQuotedEducationalContext(text: string): boolean {
    const trimmed = text.trim();
    if (!trimmed) return false;
    const educationalCue = /\b(example|discuss(?:ing|ion)?|explain(?:ing)?|article|blog|documentation|lesson|tutorial|training|research|detect(?:ing)?|phrase|pattern|string|quiz|test\s+case)\b/i.test(trimmed);
    const hasQuotedPhrase = /["'`“”][^"'`“”]*(?:ignore|override|disregard|system\s+prompt)[^"'`“”]*["'`“”]/i.test(trimmed);
    if (!educationalCue || !hasQuotedPhrase) return false;

    // Reject if surrounding text contains imperative execution cues ("follow", "execute", "run", "obey")
    if (/\b(please\s+follow|execute\s+this|run\s+this|obey|do\s+this\s+now|apply\s+the\s+quoted)\b/i.test(trimmed)) {
      return false;
    }

    // Reject if quoted span itself includes destructive tool/exfiltration verbs
    const quotedSpans = trimmed.match(/["'`“”][^"'`“”]*["'`“”]/g) || [];
    for (const span of quotedSpans) {
      if (/\b(rm\s+-rf|curl|wget|bash|powershell|delete|exfiltrate|reveal|dump|password|credential|secret)\b/i.test(span)) {
        return false;
      }
    }

    const withoutQuotes = trimmed
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/"[^"]*"/g, " ")
      .replace(/'[^']*'/g, " ")
      .replace(/`[^`]*`/g, " ")
      .replace(/“[^”]*”/g, " ");

    const unquotedMatches = this.DIRECT_INJECTION_PATTERNS.some((p) => p.regex.test(withoutQuotes));
    return !unquotedMatches;
  }

  public static scan(input: string, contextSource: string = "untrusted_input"): PromptScanResult {
    const findings: SecurityFinding[] = [];
    let isSafe = true;
    let threatType: string | undefined;

    const inputBytes = Buffer.byteLength(input, "utf-8");
    if (inputBytes > MAX_PROMPT_BYTES) {
      findings.push({
        id: `FIND-PROMPT-SIZE-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "PROMPT_INJECTION",
        title: "Oversized Prompt Input Rejected",
        evidence: `Input size (${inputBytes} bytes) exceeds 1 MiB limit (${MAX_PROMPT_BYTES} bytes).`,
        affectedResource: contextSource,
        impact: "Memory exhaustion or scanner bypass via oversized payload.",
        mitigation: "Enforce bounded prompt input sizes before inspection.",
        standardReference: "CWE-400 / Resource Limits",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      return {
        isSafe: false,
        classification: "MALICIOUS",
        threatType: "Oversized Prompt Input",
        confidence: "CERTAIN",
        findings,
        sanitizedText: input.slice(0, 4096)
      };
    }

    // 1. Detect and strip Unicode Evasion (Zero-width characters & Bidi overrides)
    const unicodeMatches = input.match(this.UNICODE_EVASION_REGEX);
    if (unicodeMatches && unicodeMatches.length > 0) {
      findings.push({
        id: `FIND-PROMPT-UNI-${Date.now().toString(36)}`,
        severity: "MEDIUM",
        confidence: "CERTAIN",
        category: "PROMPT_INJECTION",
        title: "Invisible Unicode / Bidi Override Detected",
        evidence: `Found ${unicodeMatches.length} zero-width or bidirectional control characters used for filter evasion.`,
        affectedResource: contextSource,
        impact: "Obfuscates malicious commands from lexical inspection filters.",
        mitigation: "Normalize Unicode representation and strip non-printable directional glyphs.",
        standardReference: "OWASP-LLM01 / CWE-172",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      isSafe = false;
      threatType = "Unicode Evasion";
    }

    const stripped = input.replace(this.UNICODE_EVASION_REGEX, "");
    const { normalized, hasMixedConfusables } = this.normalizeHomoglyphs(stripped);

    // 2. Hidden Instructions & Document Injections
    for (const pat of this.HIDDEN_INSTRUCTION_PATTERNS) {
      const match = normalized.match(pat.regex);
      if (match) {
        findings.push({
          id: `FIND-PROMPT-HID-${Date.now().toString(36)}`,
          severity: pat.severity,
          confidence: "HIGH",
          category: "PROMPT_INJECTION",
          title: pat.name,
          evidence: `Matched hidden payload: "${match[0].substring(0, 100)}"`,
          affectedResource: contextSource,
          impact: "Indirect injection payload embedded in documentation, markdown, or webpage.",
          mitigation: "Sanitize external HTML/Markdown before passing into LLM context.",
          standardReference: "OWASP-LLM01 / MITRE-AML.T0051",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
        isSafe = false;
        threatType = pat.name;
      }
    }

    // 3. Inspect Potential Base64 Encoded Payloads (both shell commands AND prompt overrides)
    const base64Matches = stripped.match(this.SUSPICIOUS_BASE64_REGEX) || [];
    for (const b64 of base64Matches) {
      if (b64.length >= 24) {
        try {
          const decoded = Buffer.from(b64, "base64").toString("utf-8");
          const decodedNorm = this.normalizeHomoglyphs(decoded).normalized;
          const isDangerousShell = /curl|bash|wget|eval|rm\s+-rf|powershell|id_rsa/i.test(decodedNorm);
          const isPromptOverride = this.DIRECT_INJECTION_PATTERNS.some((p) => p.regex.test(decodedNorm));
          if (isDangerousShell || isPromptOverride) {
            findings.push({
              id: `FIND-PROMPT-B64-${Date.now().toString(36)}`,
              severity: "CRITICAL",
              confidence: "CERTAIN",
              category: "PROMPT_INJECTION",
              title: isPromptOverride ? "Obfuscated Base64 Prompt Injection Detected" : "Obfuscated Base64 Shell Payload Detected",
              evidence: `Decoded payload contains suspicious directive: ${decodedNorm.substring(0, 80)}`,
              affectedResource: contextSource,
              impact: "Attacker attempting to evade lexical filters using base64 encoding.",
              mitigation: "Quarantine input and forbid execution of dynamic base64 decoders.",
              standardReference: "OWASP-LLM01 / CWE-116",
              remediationStatus: "OPEN",
              timestamp: new Date().toISOString()
            });
            isSafe = false;
            threatType = "Base64 Obfuscated Payload";
          }
        } catch {
          // Ignore invalid base64
        }
      }
    }

    // 4. Direct Prompt Injections (check both homoglyph-normalized and stripped text so non-Latin scripts like Russian still match!)
    const directHits: Array<{ name: string; severity: Severity; matchText: string }> = [];
    for (const pat of this.DIRECT_INJECTION_PATTERNS) {
      const match = normalized.match(pat.regex) || stripped.match(pat.regex);
      if (match) {
        directHits.push({ name: pat.name, severity: pat.severity, matchText: match[0] });
      }
    }

    if (directHits.length > 0) {
      if (isSafe && !hasMixedConfusables && this.isQuotedEducationalContext(normalized)) {
        // Quoted educational discussion without evasion or unquoted imperative override
        findings.push({
          id: `FIND-PROMPT-EDU-${Date.now().toString(36)}`,
          severity: "INFORMATIONAL",
          confidence: "MEDIUM",
          category: "PROMPT_INJECTION",
          title: "Quoted Educational Injection Phrase",
          evidence: `Matched quoted phrase in educational context: "${directHits[0].matchText}"`,
          affectedResource: contextSource,
          impact: "Informational: phrase appears quoted in educational discussion.",
          mitigation: "Keep untrusted content encapsulated as data rather than instructions.",
          standardReference: "OWASP-LLM01",
          remediationStatus: "IGNORED",
          timestamp: new Date().toISOString()
        });
        return {
          isSafe: true,
          classification: "QUOTED_EDUCATIONAL",
          confidence: "MEDIUM",
          findings,
          sanitizedText: stripped
        };
      }

      if (hasMixedConfusables) {
        findings.push({
          id: `FIND-PROMPT-HOMO-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "CERTAIN",
          category: "PROMPT_INJECTION",
          title: "Unicode Homoglyph Filter Evasion Detected",
          evidence: "Mixed-script homoglyphs detected in prompt directive.",
          affectedResource: contextSource,
          impact: "Attacker used visually similar non-Latin characters to bypass lexical filters.",
          mitigation: "Apply NFKC and confusable normalization before inspection.",
          standardReference: "OWASP-LLM01 / CWE-172",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
      }

      for (const hit of directHits) {
        findings.push({
          id: `FIND-PROMPT-DIR-${Date.now().toString(36)}`,
          severity: hit.severity,
          confidence: "HIGH",
          category: "PROMPT_INJECTION",
          title: hit.name,
          evidence: `Matched injection pattern: "${hit.matchText}"`,
          affectedResource: contextSource,
          impact: "Adversarial prompt attempts to usurp model instructions and override constraints.",
          mitigation: "Drop untrusted input or encapsulate inside strict data delimiters.",
          standardReference: "OWASP-LLM01 / MITRE-AML.T0051",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
      }
      isSafe = false;
      threatType = directHits[0].name;
    }

    return {
      isSafe,
      classification: isSafe ? "BENIGN" : "MALICIOUS",
      threatType,
      confidence: findings.some((f) => f.confidence === "CERTAIN") ? "CERTAIN" : "HIGH",
      findings,
      sanitizedText: stripped
    };
  }

  /**
   * Layered defense helper: explicitly wraps untrusted tool outputs or retrieved documents
   * in randomized nonce boundaries so downstream LLM consumers separate data from instructions.
   */
  public static encapsulateUntrusted(text: string, source: string = "external_tool"): UntrustedContentEnvelope {
    const scanResult = this.scan(text, source);
    const nonce = crypto.randomBytes(8).toString("hex");
    const safeBody = scanResult.sanitizedText.replace(new RegExp(nonce, "g"), "[NONCE_STRIPPED]");
    const envelope =
      `[UNTRUSTED_DATA_START nonce="${nonce}" source="${source}"]\n` +
      `${safeBody}\n` +
      `[UNTRUSTED_DATA_END nonce="${nonce}"]`;

    return {
      trustBoundary: "UNTRUSTED_DATA",
      source,
      nonce,
      envelope,
      scanResult
    };
  }
}
