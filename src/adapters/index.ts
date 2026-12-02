import { PolicyProfile, AgentActionContext, SecurityEvaluationResult } from "../types";
import { AgentShield } from "../sdk";
import { SecretGuard } from "../secret-guard";

export interface AgentAdapter {
  agentName: string;
  supportLevel: "PARTIAL" | "INSTRUCTIONS_ONLY" | "SDK_WRAPPER";
  initialize: (workspaceRoot: string, profile: PolicyProfile) => Promise<boolean>;
  interceptAction: (ctx: AgentActionContext) => SecurityEvaluationResult;
  executeProtected?: <TParams extends Record<string, unknown>, TResult>(
    actionType: AgentActionContext["actionType"],
    toolName: string,
    params: TParams,
    executor: (params: TParams) => Promise<TResult> | TResult,
    approvalToken?: string
  ) => Promise<TResult>;
}

// Concrete Tool Wrapper Interceptor (fail-closed immediately before execution, redacting secrets in error messages)
export function wrapToolExecution<TParams extends Record<string, unknown>, TResult>(
  shield: AgentShield,
  actionType: AgentActionContext["actionType"],
  toolName: string,
  fn: (params: TParams) => Promise<TResult> | TResult,
  actor: string = "agent-runtime"
): (params: TParams, approvalToken?: string) => Promise<TResult> {
  return async (params: TParams, approvalToken?: string): Promise<TResult> => {
    if (!shield) {
      throw new Error("AgentShieldBlockedError: Enforcement service unavailable (fail-closed)");
    }
    const ctx: AgentActionContext = {
      actionType,
      target: toolName,
      parameters: params,
      actor,
      approvalToken
    };

    const res = await shield.interceptActionAsync(ctx);
    if (!res.allowed) {
      const safeTool = SecretGuard.scanAndRedact(toolName, "error").redactedText;
      const safeReason = SecretGuard.scanAndRedact(res.blockedReason || "Denied", "error").redactedText;
      throw new Error(`AgentShieldBlockedError: Action '${actionType}' on '${safeTool}' blocked. Reason: ${safeReason}`);
    }

    return await fn(params);
  };
}

abstract class BaseSdkAdapter implements AgentAdapter {
  public abstract agentName: string;
  public supportLevel = "SDK_WRAPPER" as const;
  protected shield?: AgentShield;

  constructor(protected defaultProfile: PolicyProfile = "strict") {}

  protected getShield(): AgentShield {
    if (!this.shield) {
      throw new Error(`AgentShieldBlockedError: Adapter '${this.agentName}' is not initialized (fail-closed)`);
    }
    return this.shield;
  }

  public async initialize(workspaceRoot: string = process.cwd(), profile?: PolicyProfile): Promise<boolean> {
    this.shield = new AgentShield({ workspaceRoot, profile: profile || this.defaultProfile });
    return true;
  }

  public interceptAction(ctx: AgentActionContext): SecurityEvaluationResult {
    try {
      return this.getShield().interceptAction(ctx);
    } catch (err: unknown) {
      return {
        allowed: false,
        blockedReason: err instanceof Error ? err.message : "Adapter enforcement unavailable (fail-closed)",
        findings: [],
        scorePenalty: 25
      };
    }
  }

  public async executeProtected<TParams extends Record<string, unknown>, TResult>(
    actionType: AgentActionContext["actionType"],
    toolName: string,
    params: TParams,
    executor: (params: TParams) => Promise<TResult> | TResult,
    approvalToken?: string
  ): Promise<TResult> {
    const wrapped = wrapToolExecution(this.getShield(), actionType, toolName, executor);
    return wrapped(params, approvalToken);
  }
}

export class ClaudeCodeAdapter extends BaseSdkAdapter {
  public agentName = "Claude Code";

  public wrapClaudeTool<TParams extends Record<string, unknown>, TResult>(
    toolName: string,
    actionType: AgentActionContext["actionType"],
    executor: (params: TParams) => Promise<TResult> | TResult
  ) {
    if (!this.shield) {
      this.shield = new AgentShield({ profile: this.defaultProfile });
    }
    return wrapToolExecution(this.shield, actionType, toolName, executor);
  }
}

export class CursorAdapter extends BaseSdkAdapter {
  public agentName = "Cursor";
}

export class CodexAdapter extends BaseSdkAdapter {
  public agentName = "OpenAI Codex";
}

export class UniversalAgentAdapterRegistry {
  private static adapters: Map<string, AgentAdapter> = new Map();

  public static register(adapter: AgentAdapter): void {
    this.adapters.set(adapter.agentName.toLowerCase(), adapter);
  }

  public static get(name: string): AgentAdapter | undefined {
    return this.adapters.get(name.toLowerCase());
  }

  // Truthful support matrix: SDK wrappers require explicit host integration; no OS-wide automatic hooking
  public static listAll(): Array<{ name: string; support: string }> {
    return [
      { name: "Claude Code", support: "SDK_WRAPPER (Explicit Tool Wrappers & Skill Rules; requires host hook)" },
      { name: "Cursor", support: "SDK_WRAPPER (Explicit Runtime Wrapper; does not intercept unbrokered host tools)" },
      { name: "OpenAI Codex", support: "SDK_WRAPPER (Explicit Function Call Wrapper; requires host integration)" },
      { name: "LangChain", support: "UNIMPLEMENTED_NATIVE (Use wrapToolExecution SDK wrapper)" },
      { name: "LlamaIndex", support: "UNIMPLEMENTED_NATIVE (Use wrapToolExecution SDK wrapper)" },
      { name: "GitHub Copilot", support: "INSTRUCTIONS_ONLY (Advisory rules only)" },
      { name: "Windsurf", support: "INSTRUCTIONS_ONLY (Advisory rules only)" }
    ];
  }
}

UniversalAgentAdapterRegistry.register(new ClaudeCodeAdapter());
UniversalAgentAdapterRegistry.register(new CursorAdapter());
UniversalAgentAdapterRegistry.register(new CodexAdapter());
