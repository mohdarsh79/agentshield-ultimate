import * as fs from "fs";
import * as path from "path";
import { PolicyEngine } from "../core/policy-engine";
import { AuditLogger } from "../core/audit-logger";
import { EventBus } from "../core/event-bus";
import { FilesystemGuard, SafeFileBroker, FileBrokerReadResult, FileBrokerWriteResult } from "../filesystem-guard";
import { BrowserGuard } from "../browser-guard";
import { CommandGuard, SafeCommandRequest, SafeCommandResult } from "../command-guard";
import { NetworkGuard, PinnedHttpRequestOptions, PinnedHttpResponse } from "../network-guard";
import { McpGuard } from "../mcp-guard";
import { DownloadGuard } from "../download-guard";
import { PromptGuard, PromptScanResult } from "../prompt-guard";
import { SecretGuard, SecretScanResult } from "../secret-guard";
import { ApprovalEngine } from "../approval-engine";
import { RemediationEngine } from "../remediation";
import { WorkspaceScanner } from "../workspace-scanner";
import {
  AgentShieldConfig,
  AgentActionContext,
  PolicyProfile,
  SecurityEvaluationResult,
  SecurityScoreReport
} from "../types";

const ALLOWED_WORKSPACE_PROFILES: ReadonlySet<string> = new Set(["strict", "balanced", "dev"]);

export class AgentShield {
  public policyEngine: PolicyEngine;
  public auditLogger: AuditLogger;
  public approvalEngine: ApprovalEngine;
  public remediationEngine: RemediationEngine;
  public eventBus: EventBus;
  public workspaceRoot: string;
  private allowedExecutables?: string[];
  private maxDownloadBytes?: number;

  constructor(config: AgentShieldConfig = {}) {
    this.workspaceRoot = path.resolve(config.workspaceRoot || process.cwd());
    this.eventBus = EventBus.getInstance();
    this.allowedExecutables = config.allowedExecutables;
    this.maxDownloadBytes = config.maxDownloadBytes;

    // ASH-019: Workspace config may ONLY select a valid profile and NEVER override auditLogPath or key/persistence paths
    const loadedWorkspaceProfile = this.loadWorkspaceProfile();
    const effectiveProfile: PolicyProfile = config.profile || loadedWorkspaceProfile || "strict";

    this.auditLogger = new AuditLogger({
      logPath: config.auditLogPath,
      hmacKey: config.auditHmacKey,
      failClosed: config.auditFailClosed
    });

    this.policyEngine = new PolicyEngine(effectiveProfile, this.auditLogger);

    // ASH-001 & ASH-004: Do NOT load workspace-writable .agentshield/approvals.json.
    // Persistence is enabled ONLY when explicitly provided out-of-band with a >=32-byte HMAC key.
    this.approvalEngine = new ApprovalEngine({
      defaultTtlSeconds: config.defaultApprovalTtlSeconds || 300,
      maxRequests: 1000,
      authenticator: config.approvalAuthenticator,
      persistencePath: config.approvalPersistencePath,
      hmacKey: config.approvalHmacKey
    });

    this.remediationEngine = new RemediationEngine(this.workspaceRoot);
  }

  /**
   * ASH-019: Strictly rejects symlinked .agentshield directory or config.json and reads ONLY the `profile` field.
   */
  private loadWorkspaceProfile(): PolicyProfile | undefined {
    try {
      const configDir = path.join(this.workspaceRoot, ".agentshield");
      const configPath = path.join(configDir, "config.json");

      if (!fs.existsSync(configDir) || !fs.existsSync(configPath)) {
        return undefined;
      }

      const dirStat = fs.lstatSync(configDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        return undefined;
      }

      const fileStat = fs.lstatSync(configPath);
      if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
        return undefined;
      }

      const parsed = JSON.parse(fs.readFileSync(configPath, "utf-8"));
      if (parsed && typeof parsed.profile === "string" && ALLOWED_WORKSPACE_PROFILES.has(parsed.profile)) {
        return parsed.profile as PolicyProfile;
      }
    } catch {
      // Fail safely to default strict profile if workspace config is unreadable or malformed
    }
    return undefined;
  }

  public scanPrompt(prompt: string, contextName: string = "runtime_prompt"): PromptScanResult {
    return PromptGuard.scan(prompt, contextName);
  }

  public scanSecret(text: string, resourceName: string = "runtime_stream"): SecretScanResult {
    return SecretGuard.scanAndRedact(text, resourceName);
  }

  // Central Synchronous Action Interception Gate (denies hostnames in network_request per ASH-020)
  public interceptAction(ctx: AgentActionContext): SecurityEvaluationResult {
    try {
      if (!ctx || typeof ctx.actionType !== "string" || !ctx.actor) {
        return this.finalizeDenial(
          { actionType: String(ctx?.actionType || "unknown"), actor: String(ctx?.actor || "unknown"), target: String(ctx?.target || "") },
          { allowed: false, blockedReason: "Malformed action context denied (fail-closed)", findings: [], scorePenalty: 25 }
        );
      }

      // Strip any caller-supplied bypass hints; never trust untrusted action metadata
      const cleanCtx: AgentActionContext = {
        actionType: ctx.actionType,
        actor: ctx.actor,
        target: ctx.target,
        parameters: ctx.parameters,
        approvalToken: ctx.approvalToken
      };

      if (cleanCtx.actionType.startsWith("file_")) {
        const fsRes = FilesystemGuard.evaluateFileAccess(cleanCtx, this.workspaceRoot);
        if (!fsRes.allowed) return this.finalizeDenial(cleanCtx, fsRes);
      }

      if (cleanCtx.actionType.startsWith("browser_")) {
        const brwRes = BrowserGuard.evaluateBrowserAction(cleanCtx);
        if (!brwRes.allowed) return this.finalizeDenial(cleanCtx, brwRes);
      }

      if (cleanCtx.actionType === "command_execute") {
        const cmdRes = CommandGuard.evaluateCommand(cleanCtx);
        if (!cmdRes.allowed) return this.finalizeDenial(cleanCtx, cmdRes);
      }

      if (cleanCtx.actionType === "network_request") {
        const netRes = NetworkGuard.evaluateRequest(cleanCtx, {
          allowLocalhost: this.policyEngine.getProfile() === "dev"
        });
        if (!netRes.allowed) return this.finalizeDenial(cleanCtx, netRes);
      }

      if (cleanCtx.actionType === "mcp_tool_call") {
        const mcpRes = McpGuard.evaluateToolCall(cleanCtx);
        if (!mcpRes.allowed) return this.finalizeDenial(cleanCtx, mcpRes);
      }

      if (cleanCtx.actionType === "download") {
        const dlRes = DownloadGuard.evaluateDownload(cleanCtx, this.maxDownloadBytes);
        if (!dlRes.allowed) return this.finalizeDenial(cleanCtx, dlRes);
      }

      return this.evaluatePolicyAndApproval(cleanCtx);
    } catch (err: unknown) {
      return this.finalizeDenial(
        ctx,
        {
          allowed: false,
          blockedReason: `Interception gate error (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
          findings: [],
          scorePenalty: 25
        }
      );
    }
  }

  /**
   * Asynchronous Interception with Controlled DNS Resolution & Pinning Data.
   */
  public async interceptActionAsync(ctx: AgentActionContext): Promise<SecurityEvaluationResult> {
    try {
      if (!ctx || typeof ctx.actionType !== "string" || !ctx.actor) {
        return this.finalizeDenial(
          { actionType: String(ctx?.actionType || "unknown"), actor: String(ctx?.actor || "unknown"), target: String(ctx?.target || "") },
          { allowed: false, blockedReason: "Malformed action context denied (fail-closed)", findings: [], scorePenalty: 25 }
        );
      }

      if (ctx.actionType === "network_request") {
        const netRes = await NetworkGuard.evaluateRequestAsync(ctx, {
          allowLocalhost: this.policyEngine.getProfile() === "dev"
        });
        if (!netRes.allowed) return this.finalizeDenial(ctx, netRes);

        const policyAndApproval = this.evaluatePolicyAndApproval(ctx);
        return {
          ...policyAndApproval,
          pinnedAddresses: netRes.pinnedAddresses
        };
      }

      return this.interceptAction(ctx);
    } catch (err: unknown) {
      return this.finalizeDenial(
        ctx,
        {
          allowed: false,
          blockedReason: `Async interception error (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
          findings: [],
          scorePenalty: 25
        }
      );
    }
  }

  /**
   * Capability-brokered protected execution methods:
   * Side effects execute ONLY immediately after passing guard + policy + approval gates.
   */
  public async readFileProtected(actor: string, targetPath: string, approvalToken?: string): Promise<FileBrokerReadResult> {
    const ctx: AgentActionContext = { actor, actionType: "file_read", target: targetPath, parameters: { path: targetPath }, approvalToken };
    const gate = await this.interceptActionAsync(ctx);
    if (!gate.allowed) {
      return { allowed: false, evaluation: gate };
    }
    return SafeFileBroker.readFile(ctx, this.workspaceRoot);
  }

  public async writeFileProtected(
    actor: string,
    targetPath: string,
    content: string | Buffer,
    approvalToken?: string
  ): Promise<FileBrokerWriteResult> {
    const ctx: AgentActionContext = { actor, actionType: "file_write", target: targetPath, parameters: { path: targetPath }, approvalToken };
    const gate = await this.interceptActionAsync(ctx);
    if (!gate.allowed) {
      return { allowed: false, evaluation: gate };
    }
    return SafeFileBroker.writeFile(ctx, content, this.workspaceRoot);
  }

  public async fetchProtected(
    actor: string,
    url: string,
    options: PinnedHttpRequestOptions = {},
    approvalToken?: string
  ): Promise<PinnedHttpResponse> {
    const ctx: AgentActionContext = {
      actor,
      actionType: "network_request",
      target: url,
      parameters: { url },
      approvalToken
    };
    const gate = this.evaluatePolicyAndApproval(ctx);
    if (!gate.allowed) {
      this.finalizeDenial(ctx, gate);
      throw new Error(`AgentShieldBlockedError: ${gate.blockedReason}`);
    }
    return NetworkGuard.executePinnedRequest(ctx, {
      ...options,
      allowLocalhost: options.allowLocalhost ?? (this.policyEngine.getProfile() === "dev")
    });
  }

  public async executeCommandProtected(req: SafeCommandRequest, approvalToken?: string): Promise<SafeCommandResult> {
    const actor = req.actor || "agent-runtime";
    const joined = [req.executable, ...(req.args || [])].join(" ");
    const ctx: AgentActionContext = {
      actor,
      actionType: "command_execute",
      target: joined,
      parameters: { command: joined, executable: req.executable, args: req.args || [] },
      approvalToken
    };
    const gate = this.evaluatePolicyAndApproval(ctx);
    if (!gate.allowed) {
      this.finalizeDenial(ctx, gate);
      return {
        allowed: false,
        exitCode: null,
        stdout: "",
        stderr: "",
        blockedReason: gate.blockedReason,
        findings: gate.findings
      };
    }

    return CommandGuard.executeSafeCommand(req, {
      workspaceRoot: this.workspaceRoot,
      allowedExecutables: this.allowedExecutables,
      auditLogger: this.auditLogger
    });
  }

  private evaluatePolicyAndApproval(ctx: AgentActionContext): SecurityEvaluationResult {
    const policyRes = this.policyEngine.evaluateAction(ctx);

    if (policyRes.requiresApproval) {
      if (ctx.approvalToken) {
        const verifyRes = this.approvalEngine.verifyApproval(ctx.approvalToken, ctx);
        if (verifyRes.valid) {
          this.auditLogger.logAction(ctx, {
            allowed: true,
            findings: policyRes.findings,
            scorePenalty: 0
          });
          return {
            allowed: true,
            requiresApproval: false,
            findings: policyRes.findings,
            scorePenalty: 0
          };
        }
        const failRes: SecurityEvaluationResult = {
          allowed: false,
          requiresApproval: true,
          blockedReason: `Human approval verification failed: ${verifyRes.reason}`,
          findings: policyRes.findings,
          scorePenalty: 20
        };
        return this.finalizeDenial(ctx, failRes);
      }

      const approvalReq = this.approvalEngine.createRequest(
        ctx,
        policyRes.blockedReason || "Action requires explicit human authorization"
      );
      const approvalPendingRes: SecurityEvaluationResult = {
        allowed: false,
        requiresApproval: true,
        approvalToken: approvalReq.token,
        approvalRequest: approvalReq,
        blockedReason: `Action halted: Requires human approval. Approval Request ID: ${approvalReq.id}`,
        findings: policyRes.findings,
        scorePenalty: 15
      };
      return this.finalizeDenial(ctx, approvalPendingRes);
    }

    if (!policyRes.allowed) {
      return this.finalizeDenial(ctx, policyRes);
    }

    this.auditLogger.logAction(ctx, policyRes);
    return policyRes;
  }

  private finalizeDenial(ctx: AgentActionContext, res: SecurityEvaluationResult): SecurityEvaluationResult {
    this.auditLogger.logAction(ctx, res);

    const safeTarget = SecretGuard.scanAndRedact(String(ctx.target || ""), "telemetry").redactedText;
    const safeReason = res.blockedReason
      ? SecretGuard.scanAndRedact(res.blockedReason, "telemetry").redactedText
      : undefined;

    if (res.findings && res.findings.length > 0) {
      for (const finding of res.findings) {
        this.eventBus.emitSecurityFinding({
          ...finding,
          evidence: SecretGuard.scanAndRedact(finding.evidence, "telemetry").redactedText,
          affectedResource: SecretGuard.scanAndRedact(finding.affectedResource, "telemetry").redactedText
        });
      }
    } else {
      this.eventBus.emitSecurityFinding({
        id: `FIND-DENY-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "COMMAND",
        title: safeReason || "Action denied by security boundary",
        evidence: `Action ${ctx.actionType} denied on target '${safeTarget}'`,
        affectedResource: safeTarget,
        impact: "Execution halted by security guard policy.",
        mitigation: "Check security policies or obtain required approval.",
        standardReference: "Zero-Trust Enforcement",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
    }

    return safeReason !== undefined ? { ...res, blockedReason: safeReason } : res;
  }

  public scanWorkspace(): SecurityScoreReport {
    return WorkspaceScanner.scan(this.workspaceRoot);
  }
}
