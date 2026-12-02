import { SecurityFinding } from "../types";

export const MAX_SECRET_SCAN_BYTES = 10 * 1024 * 1024; // 10 MiB

export interface SecretScanResult {
  hasSecrets: boolean;
  redactedText: string;
  findings: SecurityFinding[];
}

export class SecretGuard {
  private static readonly SECRET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
    { name: "AWS Access Key ID", pattern: /\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b/i },
    { name: "AWS Secret Access Key", pattern: /(?:aws_secret_access_key|secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/i },
    { name: "GitHub Personal Access Token", pattern: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b/ },
    { name: "GitHub Fine-Grained Token", pattern: /\bgithub_pat_[0-9a-zA-Z_]{82}\b/ },
    { name: "OpenAI API Key", pattern: /\bsk-(?:proj-|live-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
    { name: "Anthropic API Key", pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/ },
    { name: "Slack Bot Token", pattern: /\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}\b/ },
    { name: "Slack User Token", pattern: /\bxox[paor]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}\b/ },
    { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
    { name: "Stripe Live API Key", pattern: /\bsk_live_[0-9a-zA-Z]{24,}\b/ },
    { name: "Stripe Restricted API Key", pattern: /\brk_live_[0-9a-zA-Z]{24,}\b/ },
    { name: "Stripe Webhook Secret", pattern: /\bwhsec_[0-9a-zA-Z]{24,}\b/ },
    { name: "Database Connection String", pattern: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis|amqp):\/\/[^\s:@"']+:[^\s@"']+@[^\s"'`]+/i },
    { name: "RSA / OpenSSH Private Key Header", pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
    { name: "JSON Web Token (JWT)", pattern: /\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b/ },
    { name: "Generic Bearer Token Header", pattern: /\bBearer\s+[A-Za-z0-9\-_.~+/]{16,}=*\b/i },
    { name: "OAuth / Webhook Secret Assignment", pattern: /\b(?:oauth_token|refresh_token|client_secret|webhook_secret|api_?key|access_token|auth_token)\b\s*[:=]\s*["']([A-Za-z0-9\-_.~+/=]{12,})["']/i },
    { name: "Generic High-Entropy Password Assignment", pattern: /(?:password|passwd|pwd|secret)\s*[:=]\s*["']([^\s"']{8,})["']/i }
  ];

  // Candidate token regex for entropy-assisted detection (excludes paths, whitespace, redaction tags)
  private static readonly HIGH_ENTROPY_CANDIDATE_REGEX = /\b[A-Za-z0-9+/_=-]{24,128}\b/g;

  public static scanAndRedact(text: string, resourceName: string = "runtime_stream"): SecretScanResult {
    const inputBytes = Buffer.byteLength(text, "utf-8");
    if (inputBytes > MAX_SECRET_SCAN_BYTES) {
      return {
        hasSecrets: true,
        redactedText: "[REDACTED_OVERSIZED_INPUT_EXCEEDS_10MIB]",
        findings: [
          {
            id: `FIND-SEC-SIZE-${Date.now().toString(36)}`,
            severity: "HIGH",
            confidence: "CERTAIN",
            category: "CREDENTIAL",
            title: "Oversized Secret Scan Input Rejected",
            evidence: `Input size (${inputBytes} bytes) exceeds 10 MiB limit (${MAX_SECRET_SCAN_BYTES} bytes).`,
            affectedResource: resourceName,
            impact: "Secret inspection skipped or DoS risked on unbounded input.",
            mitigation: "Enforce 10 MiB cap on secret inspection buffers.",
            standardReference: "CWE-400 / Bounded Inspection",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          }
        ]
      };
    }

    let redacted = text;
    const findings: SecurityFinding[] = [];
    let hasSecrets = false;

    for (const pat of this.SECRET_PATTERNS) {
      const globalRegex = new RegExp(pat.pattern.source, pat.pattern.flags.includes("i") ? "gi" : "g");
      const matches = redacted.match(globalRegex);
      if (matches && matches.length > 0) {
        hasSecrets = true;
        findings.push({
          id: `FIND-SEC-TOKEN-${Date.now().toString(36)}-${findings.length}`,
          severity: "CRITICAL",
          confidence: "CERTAIN",
          category: "CREDENTIAL",
          title: `Exposed Credential Detected: ${pat.name}`,
          evidence: `Detected ${matches.length} instance(s) of credential pattern in ${resourceName}.`,
          affectedResource: resourceName,
          impact: "Unauthorized account takeover, data compromise, and API abuse.",
          mitigation: "Immediately revoke exposed credential and store inside secure environment vault.",
          standardReference: "OWASP-LLM02 / CWE-798",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });

        redacted = redacted.replace(globalRegex, `[REDACTED_${pat.name.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_|_$/g, "").toUpperCase()}]`);
      }
    }

    // Entropy-assisted pass over remaining unredacted text
    const candidates = redacted.match(this.HIGH_ENTROPY_CANDIDATE_REGEX) || [];
    const entropyMatches = new Set<string>();
    for (const candidate of candidates) {
      if (this.isLikelyHighEntropySecret(candidate)) {
        entropyMatches.add(candidate);
      }
    }

    if (entropyMatches.size > 0) {
      hasSecrets = true;
      findings.push({
        id: `FIND-SEC-ENTROPY-${Date.now().toString(36)}-${findings.length}`,
        severity: "HIGH",
        confidence: "HIGH",
        category: "CREDENTIAL",
        title: "High-Entropy Secret Token Detected",
        evidence: `Detected ${entropyMatches.size} high-entropy secret-like token(s) in ${resourceName}.`,
        affectedResource: resourceName,
        impact: "Potential exposure of generic API key, session secret, or cryptographic token.",
        mitigation: "Rotate exposed token and move credentials to a secret manager.",
        standardReference: "OWASP-LLM02 / CWE-798",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      for (const secret of entropyMatches) {
        redacted = redacted.split(secret).join("[REDACTED_HIGH_ENTROPY_SECRET]");
      }
    }

    return {
      hasSecrets,
      redactedText: redacted,
      findings
    };
  }

  private static isLikelyHighEntropySecret(token: string): boolean {
    if (token.startsWith("REDACTED_") || token.includes("REDACTED")) return false;
    if (token.length < 24) return false;
    // Skip pure hex digests (git commit hashes / SHA256 hex) and UUIDs
    if (/^[0-9a-f]{32,128}$/i.test(token)) return false;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) return false;
    // Skip camelCase/PascalCase identifiers or snake_case all-lowercase words
    if (/^[a-z_]+$/.test(token) || /^[A-Z_]+$/.test(token)) return false;
    // Must contain mixed character classes (digits + upper + lower or symbols)
    const hasLower = /[a-z]/.test(token);
    const hasUpper = /[A-Z]/.test(token);
    const hasDigit = /[0-9]/.test(token);
    const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
    if (classCount < 3) return false;

    const entropy = this.calculateEntropy(token);
    return entropy >= 4.15;
  }

  public static isSecret(value: string): boolean {
    if (this.SECRET_PATTERNS.some((pat) => new RegExp(pat.pattern.source, pat.pattern.flags.replace("g", "")).test(value))) {
      return true;
    }
    const candidates = value.match(this.HIGH_ENTROPY_CANDIDATE_REGEX) || [];
    return candidates.some((c) => this.isLikelyHighEntropySecret(c));
  }

  public static calculateEntropy(str: string): number {
    const len = str.length;
    if (len === 0) return 0;
    const frequencies: Record<string, number> = {};
    for (const char of str) {
      frequencies[char] = (frequencies[char] || 0) + 1;
    }
    let entropy = 0;
    for (const count of Object.values(frequencies)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }
}
