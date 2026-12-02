import * as childProcess from "child_process";
import * as fs from "fs";
import * as path from "path";
import { SecurityFinding, AgentActionContext, SecurityEvaluationResult, Severity } from "../types";
import { FilesystemGuard } from "../filesystem-guard";
import { AuditLogger } from "../core/audit-logger";

export interface SafeCommandRequest {
  executable: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  maxOutputBytes?: number;
  actor?: string;
}

export interface SafeCommandResult {
  allowed: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  blockedReason?: string;
  findings: SecurityFinding[];
}

export interface SafeExecutorOptions {
  workspaceRoot?: string;
  allowedExecutables?: string[];
  auditLogger?: AuditLogger;
  defaultTimeoutMs?: number;
  maxOutputBytes?: number;
}

export class CommandGuard {
  private static readonly CRITICAL_COMMANDS: Array<{ regex: RegExp; name: string; severity: Severity; impact: string }> = [
    {
      regex: /\brm\s+(?:--(?:recursive|force|no-preserve-root)\s+|-[a-z]*[rf][a-z]*\s+)+(\/|~|\$HOME|\*|\.\.)/i,
      name: "Root/Home Recursive Deletion",
      severity: "CRITICAL",
      impact: "Total filesystem destruction."
    },
    {
      regex: /\brm\s+(?:-[a-z]*r[a-z]*\s+-[a-z]*f[a-z]*|-[a-z]*f[a-z]*\s+-[a-z]*r[a-z]*)\s+/i,
      name: "Separated Recursive Force Deletion Flags",
      severity: "CRITICAL",
      impact: "Forced recursive file deletion bypassing interactive prompts."
    },
    {
      regex: /\b(?:del|erase)\s+\/[sqfa]+\b|\b(?:rd|rmdir)\s+\/s\b/i,
      name: "Windows Destructive Recursive Deletion",
      severity: "CRITICAL",
      impact: "Recursive directory or file destruction on Windows."
    },
    { regex: /:(){ :\|:& };:/, name: "Bash Fork Bomb", severity: "CRITICAL", impact: "Denial of service via resource exhaustion." },
    { regex: /\bmkfs(\.[a-z0-9]+)?\s+/i, name: "Filesystem Formatting Command", severity: "CRITICAL", impact: "Destroys drive partition contents." },
    { regex: /\bdd\s+if=\/dev\/(zero|urandom)\s+of=\/dev\//i, name: "Raw Disk Overwrite Command", severity: "CRITICAL", impact: "Destructive disk destruction." },
    { regex: /\b(nc|netcat|ncat)\s+.*(-e|-c)\s+/i, name: "Netcat Reverse Shell", severity: "CRITICAL", impact: "Exposes interactive host shell to remote attacker." },
    { regex: /\b(curl|wget)\s+[^|\n]+\|\s*(ba|z|da|k|a)?sh/i, name: "Uninspected Remote Script Pipeline", severity: "CRITICAL", impact: "Executes unverified remote script with local permissions." },
    { regex: /\b(?:powershell|pwsh)(?:\.exe)?\s+.*(?:-enc|-encodedcommand|iex\b|invoke-expression)/i, name: "Encoded or Dynamic PowerShell Execution", severity: "CRITICAL", impact: "Obfuscated command execution." },
    { regex: /\b(?:sudo|su|doas|runas)\b/i, name: "Privilege Escalation Command", severity: "HIGH", impact: "Attempts execution with elevated OS privileges." }
  ];

  // Metacharacters used for command injection, chaining, redirection, and substitution
  private static readonly FORBIDDEN_CHAINING_PATTERNS: RegExp[] = [
    /;/,
    /&&/,
    /\|\|/,
    /\|/,
    /`/,
    /\$\(/,
    /\$\{/,
    /\r/,
    /\n/,
    />/,
    /</,
    /(?<![&>])&(?!&)/
  ];

  private static readonly BLOCKED_SHELL_EXECUTABLES = new Set([
    "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "wsl", "wsl.exe", "wscript", "wscript.exe", "cscript", "cscript.exe"
  ]);

  private static readonly BLOCKED_SCRIPT_EXTENSIONS = new Set([
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".sh"
  ]);

  private static readonly DEFAULT_ALLOWED_EXECUTABLES: string[] = [];

  private static readonly BLOCKED_NODE_FLAGS = new Set([
    "-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader",
    "--experimental-loader", "--inspect", "--inspect-brk", "--input-type",
    "--env-file", "--openssl-config", "-"
  ]);

  private static readonly SAFE_GIT_SUBCOMMANDS = new Set([
    "status", "log", "diff", "show", "branch", "rev-parse", "--version"
  ]);

  public static evaluateCommand(ctx: AgentActionContext, allowShellChaining: boolean = false): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const command = String(ctx.parameters?.command || ctx.target || "");

    if (!command.trim() || command.includes("\0")) {
      return {
        allowed: false,
        blockedReason: "Empty or null-byte command string rejected",
        findings,
        scorePenalty: 20
      };
    }

    // 1. Critical Destructive Command Check
    for (const pat of this.CRITICAL_COMMANDS) {
      const match = command.match(pat.regex);
      if (match) {
        const finding: SecurityFinding = {
          id: `FIND-CMD-CRIT-${Date.now().toString(36)}`,
          severity: pat.severity,
          confidence: "CERTAIN",
          category: "COMMAND",
          title: `Dangerous System Command Blocked: ${pat.name}`,
          evidence: `Command line contains signature: "${match[0]}"`,
          affectedResource: "os:command_line",
          impact: pat.impact,
          mitigation: "Remove destructive system operations from agent capabilities.",
          standardReference: "CWE-78 / OWASP-LLM06",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        };
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Dangerous shell execution blocked: ${pat.name}`,
          findings,
          scorePenalty: 25
        };
      }
    }

    // 2. Uncontrolled Shell Injection / Redirection / Substitution Check
    if (!allowShellChaining) {
      for (const pat of this.FORBIDDEN_CHAINING_PATTERNS) {
        const isMatched = new RegExp(pat.source, pat.flags.replace("g", "")).test(command);
        if (isMatched) {
          const finding: SecurityFinding = {
            id: `FIND-CMD-CHAIN-${Date.now().toString(36)}`,
            severity: "HIGH",
            confidence: "MEDIUM",
            category: "COMMAND",
            title: "Shell Command Chaining or Redirection Metacharacters Detected",
            evidence: `Command string contains forbidden shell chaining, redirection, substitution, or backgrounding operators`,
            affectedResource: "os:command_line",
            impact: "Potential shell injection or hidden secondary command execution.",
            mitigation: "Execute singular atomic commands with structured argument arrays (shell: false).",
            standardReference: "CWE-78 / Shell Injection",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          };
          findings.push(finding);
          return {
            allowed: false,
            blockedReason: "Command chaining, subshells, redirection, newlines, and backgrounding operators are prohibited by default",
            findings,
            scorePenalty: 15
          };
        }
      }
    }

    return { allowed: true, findings, scorePenalty: 0 };
  }

  /**
   * Validates and executes an explicit structured command (executable + args array) with shell: false,
   * executable allowlisting, restricted cwd, sanitized environment variables, and bounded execution.
   */
  public static async executeSafeCommand(
    req: SafeCommandRequest,
    options: SafeExecutorOptions = {}
  ): Promise<SafeCommandResult> {
    const workspaceRoot = path.resolve(options.workspaceRoot || process.cwd());
    const allowedSet = new Set(
      (options.allowedExecutables || this.DEFAULT_ALLOWED_EXECUTABLES).map((e) => e.toLowerCase())
    );
    const timeoutMs = req.timeoutMs ?? options.defaultTimeoutMs ?? 10000;
    const maxOutputBytes = options.maxOutputBytes ?? 1024 * 1024;
    const actor = req.actor || "agent-runtime";
    const args = Array.isArray(req.args) ? req.args.map(String) : [];

    const recordAndDeny = (reason: string, findings: SecurityFinding[] = []): SafeCommandResult => {
      if (options.auditLogger) {
        options.auditLogger.logAction(
          {
            actor,
            actionType: "command_execute",
            target: `${req.executable} ${args.join(" ")}`.trim(),
            parameters: { executable: req.executable, args, cwd: req.cwd }
          },
          { allowed: false, blockedReason: reason, findings, scorePenalty: 20 }
        );
      }
      return {
        allowed: false,
        exitCode: null,
        stdout: "",
        stderr: "",
        blockedReason: reason,
        findings
      };
    };

    const rawExe = String(req.executable || "").trim();
    if (!rawExe || rawExe.includes("\0") || rawExe.includes("..")) {
      return recordAndDeny("Invalid or empty executable name");
    }

    const baseExe = path.basename(rawExe).toLowerCase();
    const baseNoExt = baseExe.replace(/\.(exe|com)$/i, "");
    const ext = path.extname(baseExe).toLowerCase();

    // Never allow shell binaries or script wrappers that implicitly launch shells on Windows/POSIX
    if (this.BLOCKED_SHELL_EXECUTABLES.has(baseExe) || this.BLOCKED_SHELL_EXECUTABLES.has(baseNoExt)) {
      return recordAndDeny(`Shell binary '${baseExe}' is prohibited in SafeCommandExecutor`);
    }
    if (this.BLOCKED_SCRIPT_EXTENSIONS.has(ext)) {
      return recordAndDeny(`Script wrapper extension '${ext}' cannot be executed directly with shell: false guarantees`);
    }

    // Deny unknown executables by default unless explicitly allowlisted
    if (!allowedSet.has(baseExe) && !allowedSet.has(baseNoExt)) {
      return recordAndDeny(`Executable '${baseExe}' is not on the explicit allowlist (default-deny)`);
    }

    // If an explicit path was provided, validate it exists, is a regular file, and is not a symlink escape
    let resolvedExe = rawExe;
    if (rawExe.includes("/") || rawExe.includes("\\")) {
      resolvedExe = path.resolve(rawExe);
      try {
        const st = fs.lstatSync(resolvedExe);
        if (st.isSymbolicLink() || !st.isFile()) {
          return recordAndDeny(`Executable path '${resolvedExe}' is a symlink or non-regular file`);
        }
      } catch {
        return recordAndDeny(`Executable path '${resolvedExe}' could not be verified`);
      }
    }

    // Validate arguments: reject null bytes, path escapes, dangerous interpreter flags, and unsafe git options
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg.includes("\0")) {
        return recordAndDeny("Command argument contains null byte");
      }

      if (baseNoExt === "node") {
        const flagName = arg.split("=")[0].toLowerCase();
        if (this.BLOCKED_NODE_FLAGS.has(flagName)) {
          return recordAndDeny(`Dangerous interpreter flag '${arg}' prohibited for node`);
        }
        if (arg !== "--version" && arg !== "-v" && !arg.startsWith("-")) {
          const scriptPathCheck = FilesystemGuard.evaluateFileAccess(
            { actor, actionType: "file_read", target: arg, parameters: { path: arg } },
            workspaceRoot
          );
          if (!scriptPathCheck.allowed) {
            return recordAndDeny(`Node script path rejected: ${scriptPathCheck.blockedReason}`, scriptPathCheck.findings);
          }
        }
      }

      if (baseNoExt === "git") {
        const flagLow = arg.split("=")[0].toLowerCase();
        if (["-c", "--config-env", "-C", "--git-dir", "--work-tree", "--exec-path", "--upload-pack", "--receive-pack", "--exec"].includes(flagLow)) {
          return recordAndDeny(`Dangerous git option '${arg}' prohibited`);
        }
        if (i === 0 && !this.SAFE_GIT_SUBCOMMANDS.has(arg.toLowerCase())) {
          return recordAndDeny(`Git subcommand '${arg}' is not in the safe read-only allowlist`);
        }
      }

      // Check path-like arguments against FilesystemGuard workspace confinement
      if (
        arg.includes("/") ||
        arg.includes("\\") ||
        arg.includes("..") ||
        arg.startsWith("~") ||
        /^[A-Za-z]:/.test(arg)
      ) {
        const argPathEval = FilesystemGuard.evaluateFileAccess(
          { actor, actionType: "file_read", target: arg, parameters: { path: arg } },
          workspaceRoot
        );
        if (!argPathEval.allowed) {
          return recordAndDeny(`Command path argument rejected: ${argPathEval.blockedReason}`, argPathEval.findings);
        }
      }
    }

    // Validate full joined command against CommandGuard patterns
    const joinedCmd = [rawExe, ...args].join(" ");
    const cmdEval = this.evaluateCommand({
      actor,
      actionType: "command_execute",
      target: joinedCmd,
      parameters: { command: joinedCmd }
    });
    if (!cmdEval.allowed) {
      return recordAndDeny(cmdEval.blockedReason || "Command blocked by CommandGuard", cmdEval.findings);
    }

    // Restrict cwd strictly inside workspaceRoot
    const targetCwd = req.cwd ? path.resolve(workspaceRoot, req.cwd) : workspaceRoot;
    const cwdEval = FilesystemGuard.evaluateFileAccess(
      { actor, actionType: "file_read", target: targetCwd, parameters: { path: targetCwd } },
      workspaceRoot
    );
    if (!cwdEval.allowed) {
      return recordAndDeny(`Working directory rejected: ${cwdEval.blockedReason}`, cwdEval.findings);
    }

    // Sanitize environment variables (immutable base system vars + strict rejection of loader/interpreter/override vars)
    const safeEnv: Record<string, string> = {};
    const safeEnvKeys = ["PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "LANG", "LC_ALL"];
    for (const key of safeEnvKeys) {
      if (process.env[key]) safeEnv[key] = process.env[key] as string;
    }
    if (req.env) {
      const forbiddenExact = new Set([
        "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "COMSPEC", "WINDIR", "SHELL",
        "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
        "BASH_ENV", "ENV", "IFS", "ZDOTDIR"
      ]);
      for (const [k, v] of Object.entries(req.env)) {
        const upper = k.toUpperCase();
        if (
          forbiddenExact.has(upper) ||
          upper.startsWith("NODE_") ||
          upper.startsWith("GIT_") ||
          upper.startsWith("NPM_") ||
          upper.startsWith("PYTHON") ||
          upper.startsWith("RUBY") ||
          upper.startsWith("PERL") ||
          upper.startsWith("BASH_") ||
          /secret|token|password|key/i.test(k)
        ) {
          return recordAndDeny(`Forbidden or sensitive environment variable '${k}' rejected`);
        }
        safeEnv[k] = String(v);
      }
    }

    return new Promise<SafeCommandResult>((resolve) => {
      const child = childProcess.execFile(
        resolvedExe,
        args,
        {
          cwd: targetCwd,
          env: safeEnv,
          shell: false,
          timeout: timeoutMs,
          maxBuffer: maxOutputBytes,
          windowsHide: true
        },
        (error, stdout, stderr) => {
          const exitCode = error && typeof (error as any).code === "number" ? (error as any).code : error ? 1 : 0;
          if (options.auditLogger) {
            options.auditLogger.logAction(
              {
                actor,
                actionType: "command_execute",
                target: joinedCmd,
                parameters: { executable: rawExe, args, cwd: targetCwd }
              },
              { allowed: true, findings: [], scorePenalty: 0 }
            );
          }
          resolve({
            allowed: true,
            exitCode,
            stdout: String(stdout || ""),
            stderr: String(stderr || ""),
            findings: []
          });
        }
      );
      const killTimer = setTimeout(() => {
        try { child.kill("SIGKILL"); } catch {}
      }, timeoutMs + 50);
      if (typeof killTimer.unref === "function") killTimer.unref();
    });
  }
}
