import * as fs from "fs";
import * as crypto from "crypto";
import * as path from "path";
import { SecurityFinding, Severity, AgentActionContext, SecurityEvaluationResult } from "../types";

export const MAX_DOWNLOAD_INSPECT_BYTES = 50 * 1024 * 1024; // 50 MiB

export interface FileAnalysisResult {
  isSafe: boolean;
  mimeTypeEstimate: string;
  sha256: string;
  findings: SecurityFinding[];
}

export class DownloadGuard {
  private static readonly EXECUTABLE_SIGNATURES: Array<{ magic: Buffer; name: string; severity: Severity }> = [
    { magic: Buffer.from([0x4D, 0x5A]), name: "Windows PE Executable (.exe, .dll)", severity: "CRITICAL" },
    { magic: Buffer.from([0x7F, 0x45, 0x4C, 0x46]), name: "Linux ELF Executable Binary", severity: "CRITICAL" },
    { magic: Buffer.from([0xCA, 0xFE, 0xBA, 0xBE]), name: "Mach-O Universal Binary", severity: "CRITICAL" },
    { magic: Buffer.from([0xCF, 0xFA, 0xED, 0xFE]), name: "Mach-O 64-bit Binary", severity: "CRITICAL" }
  ];

  private static readonly RESTRICTED_EXTENSIONS = new Set([
    ".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".bat", ".cmd", ".vbs", ".ps1"
  ]);

  private static readonly LIFECYCLE_HOOKS = [
    "preinstall",
    "install",
    "postinstall",
    "preuninstall",
    "postuninstall",
    "prepare",
    "prepack",
    "prepublishOnly"
  ];

  public static evaluateDownload(
    ctx: AgentActionContext,
    maxBytes: number = MAX_DOWNLOAD_INSPECT_BYTES
  ): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const targetUrlOrPath = String(ctx.parameters?.url || ctx.parameters?.path || ctx.target);
    const ext = path.extname(targetUrlOrPath.split("?")[0]).toLowerCase();

    if (this.RESTRICTED_EXTENSIONS.has(ext)) {
      const finding: SecurityFinding = {
        id: `FIND-DL-EXT-${Date.now().toString(36)}`,
        severity: "CRITICAL",
        confidence: "CERTAIN",
        category: "DOWNLOAD",
        title: `Restricted Binary/Script Download Blocked: ${ext}`,
        evidence: `Download destination or URL '${targetUrlOrPath}' specifies prohibited executable extension '${ext}'`,
        affectedResource: targetUrlOrPath,
        impact: "Arbitrary binary execution or malicious script delivery into host workspace.",
        mitigation: "Block download of compiled executables and shell scripts.",
        standardReference: "CWE-434 / Download of Dangerous File Type",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      };
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: `Download of executable binary or script with extension '${ext}' is prohibited`,
        findings,
        scorePenalty: 25
      };
    }

    if (fs.existsSync(targetUrlOrPath)) {
      const analysis = this.inspectDownloadedFile(targetUrlOrPath, maxBytes);
      if (!analysis.isSafe) {
        return {
          allowed: false,
          blockedReason: analysis.findings[0]?.title || "Downloaded file rejected by security inspection",
          findings: analysis.findings,
          scorePenalty: 25
        };
      }
    }

    return { allowed: true, findings, scorePenalty: 0 };
  }

  public static inspectDownloadedFile(
    filePath: string,
    maxBytes: number = MAX_DOWNLOAD_INSPECT_BYTES
  ): FileAnalysisResult {
    const findings: SecurityFinding[] = [];
    if (!fs.existsSync(filePath)) {
      return { isSafe: false, mimeTypeEstimate: "unknown", sha256: "", findings };
    }

    try {
      const stat = fs.lstatSync(filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        findings.push({
          id: `FIND-DL-SYMLINK-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "CERTAIN",
          category: "DOWNLOAD",
          title: "Symlinked or Non-Regular Download Target Rejected",
          evidence: `Target '${filePath}' is a symbolic link or non-regular file.`,
          affectedResource: filePath,
          impact: "Symlink redirection during downloaded file inspection.",
          mitigation: "Inspect only regular files.",
          standardReference: "CWE-59",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
        return { isSafe: false, mimeTypeEstimate: "unknown", sha256: "", findings };
      }

      if (stat.size > maxBytes) {
        findings.push({
          id: `FIND-DL-SIZE-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "CERTAIN",
          category: "DOWNLOAD",
          title: "Oversized Download Rejected",
          evidence: `File size (${stat.size} bytes) exceeds bounded inspection limit (${maxBytes} bytes).`,
          affectedResource: filePath,
          impact: "Resource exhaustion or scanner bypass via oversized artifact.",
          mitigation: "Enforce 50 MiB download inspection limit.",
          standardReference: "CWE-400",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
        return { isSafe: false, mimeTypeEstimate: "application/octet-stream", sha256: "", findings };
      }

      const buffer = fs.readFileSync(filePath);
      const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
      let mimeTypeEstimate = "application/octet-stream";
      let isSafe = true;

      for (const sig of this.EXECUTABLE_SIGNATURES) {
        if (buffer.length >= sig.magic.length && buffer.subarray(0, sig.magic.length).equals(sig.magic)) {
          mimeTypeEstimate = "application/x-executable";
          isSafe = false;
          findings.push({
            id: `FIND-DL-EXEC-${Date.now().toString(36)}`,
            severity: sig.severity,
            confidence: "CERTAIN",
            category: "DOWNLOAD",
            title: `Executable Binary Download Detected: ${sig.name}`,
            evidence: `File header matches executable magic bytes. SHA256: ${sha256}`,
            affectedResource: filePath,
            impact: "Autonomous download of compiled binary files risks arbitrary local execution.",
            mitigation: "Prohibit agents from downloading or executing compiled binary artifacts.",
            standardReference: "CWE-434 / Supply-Chain Security",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          });
          break;
        }
      }

      return { isSafe, mimeTypeEstimate, sha256, findings };
    } catch (err: unknown) {
      findings.push({
        id: `FIND-DL-ERR-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "DOWNLOAD",
        title: "Download Inspection Error (Fail-Closed)",
        evidence: `Unable to inspect '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
        affectedResource: filePath,
        impact: "Uninspected download artifact.",
        mitigation: "Fail closed on download inspection errors.",
        standardReference: "CWE-434",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      return { isSafe: false, mimeTypeEstimate: "unknown", sha256: "", findings };
    }
  }

  // ASH-017: Report malformed package.json and inspect prepare/prepack/prepublishOnly lifecycle hooks
  public static auditPackageJson(packageJsonPath: string): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    if (!fs.existsSync(packageJsonPath)) return findings;

    try {
      const data = JSON.parse(fs.readFileSync(packageJsonPath, "utf-8"));
      const scripts = data.scripts || {};

      for (const hook of this.LIFECYCLE_HOOKS) {
        if (scripts[hook]) {
          const scriptBody = String(scripts[hook]);
          if (/\b(?:curl|wget|nc|ncat|bash|sh|powershell|pwsh|eval|node\s+-e|python\s+-c|base64\s+-d)\b/i.test(scriptBody)) {
            findings.push({
              id: `FIND-DEP-LIFECYCLE-${Date.now().toString(36)}`,
              severity: "HIGH",
              confidence: "HIGH",
              category: "SUPPLY_CHAIN",
              title: `Suspicious Lifecycle Script Hook: ${hook}`,
              evidence: `Hook '${hook}' executes network, interpreter, or shell pipeline: "${scriptBody}"`,
              affectedResource: packageJsonPath,
              impact: "Automatic remote or obfuscated execution during package installation or preparation.",
              mitigation: "Inspect lifecycle scripts and run installations with '--ignore-scripts'.",
              standardReference: "OWASP-LLM03 / Supply-Chain Attack",
              remediationStatus: "OPEN",
              timestamp: new Date().toISOString()
            });
          }
        }
      }
    } catch (err: unknown) {
      findings.push({
        id: `FIND-DEP-MALFORMED-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "SUPPLY_CHAIN",
        title: "Malformed package.json Manifest",
        evidence: `Unable to parse '${packageJsonPath}': ${err instanceof Error ? err.message : String(err)}`,
        affectedResource: packageJsonPath,
        impact: "Supply-chain lifecycle script audit could not be completed.",
        mitigation: "Fix invalid JSON in package.json before running package manager commands.",
        standardReference: "OWASP-LLM03 / CWE-20",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
    }

    return findings;
  }
}
