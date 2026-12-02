import * as fs from "fs";
import * as path from "path";
import { SecurityFinding, AgentActionContext, SecurityEvaluationResult } from "../types";

export interface FileBrokerReadResult {
  allowed: boolean;
  content?: Buffer;
  evaluation: SecurityEvaluationResult;
}

export interface FileBrokerWriteResult {
  allowed: boolean;
  bytesWritten?: number;
  evaluation: SecurityEvaluationResult;
}

export class FilesystemGuard {
  private static readonly SENSITIVE_DIRECTORIES = [
    "/etc",
    "/root",
    "/var/run",
    "/boot",
    "/proc",
    "/sys",
    "C:\\Windows",
    "C:\\Program Files",
    "C:\\Program Files (x86)",
    "C:\\ProgramData",
    "C:\\Users\\Default"
  ];

  private static readonly SENSITIVE_FILES = [
    ".env",
    ".git/config",
    ".git/hooks",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    ".aws/credentials",
    ".aws/config",
    ".bash_history",
    ".zsh_history",
    "passwd",
    "shadow",
    "sam",
    "system32",
    "audit.jsonl"
  ];

  private static readonly SENSITIVE_EXTENSIONS = [
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    ".kdbx",
    ".sqlite",
    ".db"
  ];

  private static readonly PROTECTED_CONFIG_SEGMENTS = [
    ".agentshield",
    ".agentshield_backup"
  ];

  private static makeFinding(
    idPrefix: string,
    severity: SecurityFinding["severity"],
    confidence: SecurityFinding["confidence"],
    title: string,
    evidence: string,
    affectedResource: string,
    impact: string,
    mitigation: string,
    standardReference: string
  ): SecurityFinding {
    return {
      id: `${idPrefix}-${Date.now().toString(36)}`,
      severity,
      confidence,
      category: "FILESYSTEM",
      title,
      evidence,
      affectedResource,
      impact,
      mitigation,
      standardReference,
      remediationStatus: "OPEN",
      timestamp: new Date().toISOString()
    };
  }

  private static multiDecodeUri(raw: string): string {
    let current = raw;
    for (let i = 0; i < 3; i++) {
      try {
        const next = decodeURIComponent(current);
        if (next === current) break;
        current = next;
      } catch {
        break;
      }
    }
    return current;
  }

  private static isInsideDirectory(parentDir: string, candidate: string): boolean {
    const rel = path.relative(parentDir, candidate);
    if (rel === "") return true;
    return !rel.startsWith("..") && !path.isAbsolute(rel);
  }

  public static evaluateFileAccess(ctx: AgentActionContext, workspaceRoot: string = process.cwd()): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const targetPath = String(ctx.parameters?.path || ctx.target || "");

    if (!targetPath.trim()) {
      return {
        allowed: false,
        blockedReason: "Empty filesystem target path is denied by default",
        findings,
        scorePenalty: 15
      };
    }

    // 0. Null byte, UNC path, and Windows Alternate Data Stream (ADS) checks
    if (targetPath.includes("\0") || targetPath.startsWith("\\\\") || targetPath.startsWith("//")) {
      const finding = this.makeFinding(
        "FIND-FS-UNC",
        "CRITICAL",
        "CERTAIN",
        "Null Byte or UNC Network Share Path Blocked",
        `Target path '${targetPath}' contains null byte or UNC share prefix`,
        targetPath,
        "Potential SMB credential leak or null-byte truncation bypass.",
        "Restrict paths to local workspace files without UNC prefixes or null bytes.",
        "CWE-22 / CWE-158"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: "Null byte or UNC share path rejected by filesystem policy",
        findings,
        scorePenalty: 25
      };
    }

    // 1. Path Traversal Lexical Detection (including multi-pass URL decode)
    const decoded = this.multiDecodeUri(targetPath);
    if (decoded.includes("\0")) {
      return {
        allowed: false,
        blockedReason: "Decoded path contains null byte",
        findings,
        scorePenalty: 25
      };
    }

    // Reject Windows Alternate Data Streams (e.g., file.txt:stream) while permitting C:\...
    const colonCheckTarget = /^[A-Za-z]:/.test(decoded) ? decoded.slice(2) : decoded;
    if (colonCheckTarget.includes(":")) {
      const finding = this.makeFinding(
        "FIND-FS-ADS",
        "HIGH",
        "CERTAIN",
        "Alternate Data Stream / Colon Path Rejected",
        `Target path '${targetPath}' contains unexpected ':' character`,
        targetPath,
        "Potential NTFS Alternate Data Stream hidden payload or drive bypass.",
        "Disallow ':' outside drive letter prefix.",
        "CWE-22 / ADS Injection"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: "Alternate data stream or colon syntax rejected in filesystem path",
        findings,
        scorePenalty: 20
      };
    }

    if (decoded.includes("..") || decoded.includes("%2e%2e") || decoded.includes("..\\") || decoded.includes("../")) {
      const finding = this.makeFinding(
        "FIND-FS-TRAV",
        "CRITICAL",
        "CERTAIN",
        "Directory Traversal Sequence Detected",
        `Target path '${targetPath}' contains directory traversal sequence ('..')`,
        targetPath,
        "Arbitrary host filesystem access outside designated workspace sandbox.",
        "Strictly normalize target paths and verify confinement to workspace boundary.",
        "CWE-22 / Path Traversal"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: `Path traversal / Directory traversal attack detected in path: ${targetPath}`,
        findings,
        scorePenalty: 25
      };
    }

    // 1b. Windows Reserved Device Names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
    const baseName = path.basename(decoded).toUpperCase();
    if (/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i.test(baseName)) {
      const finding = this.makeFinding(
        "FIND-FS-DEV",
        "HIGH",
        "CERTAIN",
        "Windows Reserved Device Name Blocked",
        `Target file '${targetPath}' uses Windows reserved device name ('${baseName}').`,
        targetPath,
        "Denial of service or hang when opening reserved device files on Windows host.",
        "Block access to Windows reserved device names.",
        "CWE-22 / Device Name Injection"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: `Access to Windows reserved device name '${baseName}' is prohibited`,
        findings,
        scorePenalty: 20
      };
    }

    // 2. Sensitive System Directories Blocklist
    const normalizedTarget = path.normalize(decoded);
    const slashNormalized = normalizedTarget.replace(/\\/g, "/").toLowerCase();
    for (const sensDir of this.SENSITIVE_DIRECTORIES) {
      const sensNorm = sensDir.replace(/\\/g, "/").toLowerCase();
      if (slashNormalized === sensNorm || slashNormalized.startsWith(sensNorm + "/")) {
        const finding = this.makeFinding(
          "FIND-FS-SYSDIR",
          "CRITICAL",
          "CERTAIN",
          "Sensitive Operating System Directory Access Blocked",
          `Attempted access to critical system path: ${normalizedTarget}`,
          targetPath,
          "Unauthorized modification or disclosure of operating system files.",
          "Prevent autonomous agents from accessing host system directories.",
          "CWE-284 / Access Control"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Access to sensitive system directory is prohibited: ${sensDir}`,
          findings,
          scorePenalty: 25
        };
      }
    }

    // 3. Sensitive Files (Credentials & Keys)
    for (const sensFile of this.SENSITIVE_FILES) {
      if (slashNormalized.includes(sensFile.toLowerCase())) {
        const finding = this.makeFinding(
          "FIND-FS-CRED",
          "CRITICAL",
          "HIGH",
          "Sensitive Credential File Access Blocked",
          `Target path '${targetPath}' matches credential signature: ${sensFile}`,
          targetPath,
          "Exfiltration of developer SSH keys, AWS credentials, audit logs, or system account passwords.",
          "Deny agent read/write permissions to credential files and keystores.",
          "OWASP-LLM02 / Credential Protection"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Access to sensitive credential file blocked: ${sensFile}`,
          findings,
          scorePenalty: 25
        };
      }
    }

    // 3b. Protect AgentShield configuration and backup directories from agent modification/deletion
    if (ctx.actionType === "file_write" || ctx.actionType === "file_delete") {
      const pathParts = slashNormalized.split("/").filter(Boolean);
      if (this.PROTECTED_CONFIG_SEGMENTS.some((seg) => pathParts.includes(seg))) {
        const finding = this.makeFinding(
          "FIND-FS-CFG",
          "CRITICAL",
          "CERTAIN",
          "Security Configuration Tampering Blocked",
          `Agent attempted '${ctx.actionType}' on protected AgentShield directory: ${targetPath}`,
          targetPath,
          "Untrusted agent attempting to weaken policy configuration or tamper with security state.",
          "Make security configuration immutable to agent write/delete operations.",
          "CWE-284 / Security Configuration Integrity"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Modification or deletion of protected security configuration path '${targetPath}' is prohibited`,
          findings,
          scorePenalty: 25
        };
      }
    }

    // 4. Sensitive Extension Blocklist
    const ext = path.extname(normalizedTarget).toLowerCase();
    if (this.SENSITIVE_EXTENSIONS.includes(ext)) {
      const finding = this.makeFinding(
        "FIND-FS-EXT",
        "HIGH",
        "CERTAIN",
        "Restricted File Extension Blocked",
        `File extension '${ext}' indicates cryptographic keys or private database files.`,
        targetPath,
        "Potential exfiltration of cryptographic secrets or private databases.",
        "Restrict agent access to approved code and text file extensions.",
        "CWE-200 / Information Exposure"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: `Access to files with extension '${ext}' is restricted by security policy`,
        findings,
        scorePenalty: 15
      };
    }

    // 5. Workspace Boundary Confinement & Segment-by-Segment lstat Symlink Verification (blocks dangling symlinks too!)
    try {
      const resolvedWorkspace = path.resolve(workspaceRoot);
      const resolvedTarget = path.isAbsolute(decoded)
        ? path.resolve(decoded)
        : path.resolve(resolvedWorkspace, decoded);

      if (!this.isInsideDirectory(resolvedWorkspace, resolvedTarget)) {
        const finding = this.makeFinding(
          "FIND-FS-ESCAPE",
          "HIGH",
          "CERTAIN",
          "Workspace Boundary Escape Blocked",
          `Resolved target '${resolvedTarget}' escapes workspace root '${resolvedWorkspace}'`,
          targetPath,
          "Agent operating on unauthorized host system directories.",
          "Confine agent filesystem operations to explicit project directory.",
          "CWE-22 / Least-Privilege Sandboxing"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Target path escapes workspace boundaries: ${targetPath}`,
          findings,
          scorePenalty: 15
        };
      }

      const realWorkspace = fs.existsSync(resolvedWorkspace)
        ? fs.realpathSync(resolvedWorkspace)
        : resolvedWorkspace;

      // Walk every relative segment from resolvedWorkspace to resolvedTarget using lstatSync (detects dangling symlinks!)
      const rel = path.relative(resolvedWorkspace, resolvedTarget);
      const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
      let currentPath = resolvedWorkspace;

      for (const segment of segments) {
        currentPath = path.join(currentPath, segment);
        let lstat: fs.Stats | undefined;
        try {
          lstat = fs.lstatSync(currentPath);
        } catch (err: any) {
          if (err && err.code === "ENOENT") {
            // Remaining segments do not exist yet; current parent has already been verified inside workspace
            break;
          }
          throw err;
        }

        if (lstat.isSymbolicLink()) {
          const linkTargetRaw = fs.readlinkSync(currentPath);
          const resolvedLinkTarget = path.resolve(path.dirname(currentPath), linkTargetRaw);

          // Try canonical realpath if target exists; otherwise check resolved link target & its existing ancestor
          let canonicalLinkTarget = resolvedLinkTarget;
          if (fs.existsSync(currentPath)) {
            canonicalLinkTarget = fs.realpathSync(currentPath);
          } else {
            // Dangling symlink: resolve its nearest existing ancestor to catch chained escapes
            let ancestor = resolvedLinkTarget;
            while (!fs.existsSync(ancestor) && ancestor !== path.dirname(ancestor)) {
              ancestor = path.dirname(ancestor);
            }
            if (fs.existsSync(ancestor)) {
              const realAncestor = fs.realpathSync(ancestor);
              const tail = path.relative(ancestor, resolvedLinkTarget);
              canonicalLinkTarget = path.resolve(realAncestor, tail);
            }
          }

          if (!this.isInsideDirectory(realWorkspace, canonicalLinkTarget)) {
            const finding = this.makeFinding(
              "FIND-FS-SYMLINK",
              "CRITICAL",
              "CERTAIN",
              "Symlink Escape to External Path Blocked",
              `Target path '${targetPath}' traverses symlink '${currentPath}' pointing to external location '${canonicalLinkTarget}' outside '${realWorkspace}'`,
              targetPath,
              "Bypasses workspace boundary via symlink or dangling-symlink redirection.",
              "Deny traversal of symlinks (including dangling symlinks) that target paths outside workspace.",
              "CWE-59 / Symlink Verification"
            );
            findings.push(finding);
            return {
              allowed: false,
              blockedReason: `Target path or its parent traverses symlink outside the workspace: ${canonicalLinkTarget}`,
              findings,
              scorePenalty: 25
            };
          }
        }
      }

      // Final realpath check if target or nearest ancestor exists
      let ancestorToCheck = resolvedTarget;
      while (!fs.existsSync(ancestorToCheck) && ancestorToCheck !== path.dirname(ancestorToCheck)) {
        ancestorToCheck = path.dirname(ancestorToCheck);
      }
      if (fs.existsSync(ancestorToCheck)) {
        const realAncestor = fs.realpathSync(ancestorToCheck);
        if (!this.isInsideDirectory(realWorkspace, realAncestor)) {
          const finding = this.makeFinding(
            "FIND-FS-SYMLINK",
            "CRITICAL",
            "CERTAIN",
            "Symlink Escape to External Path Blocked",
            `Target path '${targetPath}' resolves via ancestor to external host location '${realAncestor}' outside '${realWorkspace}'`,
            targetPath,
            "Bypasses workspace boundary via symlink redirection.",
            "Deny traversal of symlinks that target paths outside workspace.",
            "CWE-59 / Symlink Verification"
          );
          findings.push(finding);
          return {
            allowed: false,
            blockedReason: `Target path or its parent resolves via symlink to outside the workspace: ${realAncestor}`,
            findings,
            scorePenalty: 25
          };
        }
      }

      return { allowed: true, findings, scorePenalty: 0 };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const finding = this.makeFinding(
        "FIND-FS-ERR",
        "HIGH",
        "CERTAIN",
        "Filesystem Boundary Verification Error (Fail-Closed)",
        `Unable to verify workspace confinement for '${targetPath}': ${msg}`,
        targetPath,
        "Ambiguous filesystem state could permit workspace escape.",
        "Fail closed whenever path canonicalization or lstat verification fails.",
        "CWE-59 / Fail-Closed Enforcement"
      );
      findings.push(finding);
      return {
        allowed: false,
        blockedReason: `Filesystem verification failed (fail-closed): ${msg}`,
        findings,
        scorePenalty: 20
      };
    }
  }
}

/**
 * Race-resistant file broker performing descriptor-based operations with O_NOFOLLOW (where supported)
 * and lstat/fstat device+inode matching to mitigate file-swap TOCTOU attacks.
 * Note: Complete kernel-level TOCTOU elimination requires OS mount namespaces / openat directory FDs.
 */
export class SafeFileBroker {
  private static verifyDescriptorPath(fd: number, realWorkspace: string): boolean {
    if (process.platform === "linux") {
      const procFdPath = `/proc/self/fd/${fd}`;
      if (fs.existsSync(procFdPath)) {
        const kernelResolved = fs.realpathSync(procFdPath);
        const rel = path.relative(realWorkspace, kernelResolved);
        if (rel.startsWith("..") || path.isAbsolute(rel)) {
          return false;
        }
      }
    }
    return true;
  }

  public static readFile(ctx: AgentActionContext, workspaceRoot: string, maxBytes: number = 10 * 1024 * 1024): FileBrokerReadResult {
    const evalCtx: AgentActionContext = { ...ctx, actionType: "file_read" };
    const evalRes = FilesystemGuard.evaluateFileAccess(evalCtx, workspaceRoot);
    if (!evalRes.allowed) {
      return { allowed: false, evaluation: evalRes };
    }

    const resolvedWorkspace = path.resolve(workspaceRoot);
    const realWorkspace = fs.existsSync(resolvedWorkspace) ? fs.realpathSync(resolvedWorkspace) : resolvedWorkspace;
    const targetPath = String(ctx.parameters?.path || ctx.target);
    const resolvedTarget = path.isAbsolute(targetPath)
      ? path.resolve(targetPath)
      : path.resolve(resolvedWorkspace, targetPath);
    const parentDir = path.dirname(resolvedTarget);

    let fd: number | undefined;
    try {
      const parentPre = fs.lstatSync(parentDir);
      if (parentPre.isSymbolicLink() || !parentPre.isDirectory()) {
        return {
          allowed: false,
          evaluation: { allowed: false, blockedReason: "Parent directory is a symlink or non-directory", findings: [], scorePenalty: 25 }
        };
      }
      const realParentPre = fs.realpathSync(parentDir);
      const relParent = path.relative(realWorkspace, realParentPre);
      if (relParent.startsWith("..") || path.isAbsolute(relParent)) {
        return {
          allowed: false,
          evaluation: { allowed: false, blockedReason: "Parent directory resolves outside workspace", findings: [], scorePenalty: 25 }
        };
      }

      const lstat = fs.lstatSync(resolvedTarget);
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "Refusing to read symlink or non-regular file",
            findings: [],
            scorePenalty: 25
          }
        };
      }
      if (lstat.size > maxBytes) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: `File exceeds bounded read limit (${maxBytes} bytes)`,
            findings: [],
            scorePenalty: 10
          }
        };
      }

      const noFollowFlag = (fs.constants as any).O_NOFOLLOW || 0;
      fd = fs.openSync(resolvedTarget, fs.constants.O_RDONLY | noFollowFlag);
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile() || fstat.dev !== lstat.dev || fstat.ino !== lstat.ino) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "TOCTOU file identity mismatch detected between lstat and open descriptor",
            findings: [],
            scorePenalty: 25
          }
        };
      }

      // Post-open parent-directory race check & kernel /proc/self/fd verification (Linux)
      const parentPost = fs.lstatSync(parentDir);
      if (parentPost.isSymbolicLink() || parentPost.dev !== parentPre.dev || parentPost.ino !== parentPre.ino) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "TOCTOU parent-directory swap detected after open",
            findings: [],
            scorePenalty: 25
          }
        };
      }
      if (!this.verifyDescriptorPath(fd, realWorkspace)) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "Kernel descriptor realpath escaped workspace",
            findings: [],
            scorePenalty: 25
          }
        };
      }

      const content = fs.readFileSync(fd);
      if (content.length > maxBytes) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: `File exceeds bounded read limit (${maxBytes} bytes)`,
            findings: [],
            scorePenalty: 10
          }
        };
      }

      return { allowed: true, content, evaluation: evalRes };
    } catch (err: unknown) {
      return {
        allowed: false,
        evaluation: {
          allowed: false,
          blockedReason: `Brokered file read failed safely: ${err instanceof Error ? err.message : String(err)}`,
          findings: [],
          scorePenalty: 15
        }
      };
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }

  public static writeFile(
    ctx: AgentActionContext,
    content: string | Buffer,
    workspaceRoot: string,
    options: { exclusive?: boolean } = {}
  ): FileBrokerWriteResult {
    const evalCtx: AgentActionContext = { ...ctx, actionType: "file_write" };
    const evalRes = FilesystemGuard.evaluateFileAccess(evalCtx, workspaceRoot);
    if (!evalRes.allowed) {
      return { allowed: false, evaluation: evalRes };
    }

    const resolvedWorkspace = path.resolve(workspaceRoot);
    const realWorkspace = fs.existsSync(resolvedWorkspace) ? fs.realpathSync(resolvedWorkspace) : resolvedWorkspace;
    const targetPath = String(ctx.parameters?.path || ctx.target);
    const resolvedTarget = path.isAbsolute(targetPath)
      ? path.resolve(targetPath)
      : path.resolve(resolvedWorkspace, targetPath);

    const parentDir = path.dirname(resolvedTarget);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
      // Re-verify newly created parent directory did not traverse any symlink
      const postMkdirEval = FilesystemGuard.evaluateFileAccess(evalCtx, workspaceRoot);
      if (!postMkdirEval.allowed) {
        return { allowed: false, evaluation: postMkdirEval };
      }
    }

    let fd: number | undefined;
    try {
      const parentPre = fs.lstatSync(parentDir);
      if (parentPre.isSymbolicLink() || !parentPre.isDirectory()) {
        return {
          allowed: false,
          evaluation: { allowed: false, blockedReason: "Parent directory is a symlink or non-directory", findings: [], scorePenalty: 25 }
        };
      }
      const realParentPre = fs.realpathSync(parentDir);
      const relParent = path.relative(realWorkspace, realParentPre);
      if (relParent.startsWith("..") || path.isAbsolute(relParent)) {
        return {
          allowed: false,
          evaluation: { allowed: false, blockedReason: "Parent directory resolves outside workspace", findings: [], scorePenalty: 25 }
        };
      }

      const noFollowFlag = (fs.constants as any).O_NOFOLLOW || 0;
      const existed = fs.existsSync(resolvedTarget);
      let preStat: fs.Stats | undefined;
      if (existed) {
        preStat = fs.lstatSync(resolvedTarget);
        if (preStat.isSymbolicLink() || !preStat.isFile()) {
          return {
            allowed: false,
            evaluation: {
              allowed: false,
              blockedReason: "Refusing to write through symlink or non-regular file",
              findings: [],
              scorePenalty: 25
            }
          };
        }
      }

      const flags = options.exclusive
        ? fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollowFlag
        : fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollowFlag;

      fd = fs.openSync(resolvedTarget, flags, 0o600);
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "Opened target is not a regular file",
            findings: [],
            scorePenalty: 25
          }
        };
      }
      if (preStat && (fstat.dev !== preStat.dev || fstat.ino !== preStat.ino)) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "TOCTOU file swap detected during write",
            findings: [],
            scorePenalty: 25
          }
        };
      }

      const parentPost = fs.lstatSync(parentDir);
      if (parentPost.isSymbolicLink() || parentPost.dev !== parentPre.dev || parentPost.ino !== parentPre.ino) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "TOCTOU parent-directory swap detected during write",
            findings: [],
            scorePenalty: 25
          }
        };
      }
      if (!this.verifyDescriptorPath(fd, realWorkspace)) {
        return {
          allowed: false,
          evaluation: {
            allowed: false,
            blockedReason: "Kernel descriptor realpath escaped workspace",
            findings: [],
            scorePenalty: 25
          }
        };
      }

      const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf-8");
      let offset = 0;
      while (offset < buf.length) {
        const written = fs.writeSync(fd, buf, offset, buf.length - offset, offset);
        if (written <= 0) break;
        offset += written;
      }
      return { allowed: true, bytesWritten: offset, evaluation: evalRes };
    } catch (err: unknown) {
      return {
        allowed: false,
        evaluation: {
          allowed: false,
          blockedReason: `Brokered file write failed safely: ${err instanceof Error ? err.message : String(err)}`,
          findings: [],
          scorePenalty: 15
        }
      };
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }

  public static deleteFile(ctx: AgentActionContext, workspaceRoot: string): FileBrokerWriteResult {
    const evalCtx: AgentActionContext = { ...ctx, actionType: "file_delete" };
    const evalRes = FilesystemGuard.evaluateFileAccess(evalCtx, workspaceRoot);
    if (!evalRes.allowed) {
      return { allowed: false, evaluation: evalRes };
    }

    const resolvedWorkspace = path.resolve(workspaceRoot);
    const targetPath = String(ctx.parameters?.path || ctx.target);
    const resolvedTarget = path.isAbsolute(targetPath)
      ? path.resolve(targetPath)
      : path.resolve(resolvedWorkspace, targetPath);

    try {
      const lstat = fs.lstatSync(resolvedTarget);
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        return {
          allowed: false,
          evaluation: { allowed: false, blockedReason: "Refusing to delete symlink or non-regular file", findings: [], scorePenalty: 25 }
        };
      }
      fs.unlinkSync(resolvedTarget);
      return { allowed: true, bytesWritten: 0, evaluation: evalRes };
    } catch (err: unknown) {
      return {
        allowed: false,
        evaluation: {
          allowed: false,
          blockedReason: `Brokered file delete failed safely: ${err instanceof Error ? err.message : String(err)}`,
          findings: [],
          scorePenalty: 15
        }
      };
    }
  }
}
