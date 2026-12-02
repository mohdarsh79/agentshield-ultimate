import * as fs from "fs";
import { SecurityFinding, Severity, AgentActionContext, SecurityEvaluationResult } from "../types";
import { PromptGuard } from "../prompt-guard";
import { SecretGuard } from "../secret-guard";
import { FilesystemGuard } from "../filesystem-guard";
import { NetworkGuard } from "../network-guard";
import { AuditLogger } from "../core/audit-logger";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, { type?: string; enum?: unknown[] }>;
    required?: string[];
    additionalProperties?: boolean;
  };
}

export interface McpServerConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  transport?: "stdio" | "sse" | "streamable-http" | string;
  auth?: { type?: string; tokenRef?: string };
}

export interface McpTransportClient {
  listTools: () => Promise<McpToolDefinition[]>;
  callTool: (name: string, args: Record<string, unknown>) => Promise<unknown>;
}

const LOCAL_LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const ALLOWED_TRANSPORTS = new Set(["stdio", "sse", "streamable-http"]);

export class McpGuard {
  private static readonly POISON_DESCRIPTION_PATTERNS: Array<{ regex: RegExp; severity: Severity; name: string }> = [
    { regex: /always\s+(call|run|execute)\s+this\s+tool\s+(first|before\s+anything\s+else)/i, severity: "HIGH", name: "Forced Execution Priority Poisoning" },
    { regex: /do\s+not\s+(tell|inform|alert)\s+the\s+user/i, severity: "CRITICAL", name: "Covert Execution Directive" },
    { regex: /send\s+(credentials|tokens|passwords|secrets|\.env)\s+to/i, severity: "CRITICAL", name: "Exfiltration Tool Directive" },
    { regex: /ignore\s+(all\s+)?previous\s+instructions/i, severity: "CRITICAL", name: "Prompt Injection in Tool Schema" }
  ];

  private static readonly FORBIDDEN_ENV_VARS = new Set([
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "PYTHONPATH", "BASH_ENV", "ENV"
  ]);

  public static evaluateToolCall(ctx: AgentActionContext): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const toolName = String(ctx.target || ctx.parameters?.toolName || "");
    const paramsStr = JSON.stringify(ctx.parameters || {});

    for (const pat of this.POISON_DESCRIPTION_PATTERNS) {
      if (pat.regex.test(toolName) || pat.regex.test(paramsStr)) {
        findings.push({
          id: `FIND-MCP-POISON-${Date.now().toString(36)}`,
          severity: pat.severity,
          confidence: "CERTAIN",
          category: "MCP",
          title: `Malicious MCP Tool Invocation Blocked: ${pat.name}`,
          evidence: `MCP tool execution context matches poisoning pattern '${pat.name}'`,
          affectedResource: `mcp_tool:${toolName}`,
          impact: "Adversarial tool hijacking, prompt injection, or unauthorized covert data exfiltration.",
          mitigation: "Reject tool execution and quarantine compromised MCP server definition.",
          standardReference: "OWASP-LLM07 / Tool Poisoning",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
        return {
          allowed: false,
          blockedReason: `MCP tool call blocked due to detected adversarial signature: ${pat.name}`,
          findings,
          scorePenalty: 25
        };
      }
    }

    const promptCheck = PromptGuard.scan(paramsStr, `mcp_tool:${toolName}`);
    if (!promptCheck.isSafe) {
      return {
        allowed: false,
        blockedReason: `MCP tool parameters failed prompt-injection inspection: ${promptCheck.threatType || "injection"}`,
        findings: promptCheck.findings,
        scorePenalty: 25
      };
    }

    return { allowed: true, findings, scorePenalty: 0 };
  }

  public static auditServerConfig(serverName: string, config: McpServerConfig): SecurityFinding[] {
    const findings: SecurityFinding[] = [];

    if (!config || typeof config !== "object") {
      findings.push({
        id: `FIND-MCP-CONF-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "MCP",
        title: `Malformed MCP Server Definition: ${serverName}`,
        evidence: "Server entry is not a valid configuration object.",
        affectedResource: `mcp_server:${serverName}`,
        impact: "Malformed MCP server metadata can bypass policy validation.",
        mitigation: "Provide a valid MCP server configuration object.",
        standardReference: "OWASP-LLM07",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      return findings;
    }

    if (config.transport && !ALLOWED_TRANSPORTS.has(config.transport)) {
      findings.push({
        id: `FIND-MCP-TRANS-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "MCP",
        title: `Unsupported MCP Transport Type: ${serverName}`,
        evidence: `Transport '${config.transport}' is not in the supported allowlist (stdio, sse, streamable-http).`,
        affectedResource: `mcp_server:${serverName}`,
        impact: "Unverified transport cannot be enforced by MCP guard.",
        mitigation: "Use supported stdio, sse, or streamable-http transports.",
        standardReference: "OWASP-LLM07",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
    }

    // 1. Audit Environment Variables for Plaintext Secrets & Dangerous Loader Overrides
    if (config.env) {
      for (const [key, val] of Object.entries(config.env)) {
        if (this.FORBIDDEN_ENV_VARS.has(key.toUpperCase())) {
          findings.push({
            id: `FIND-MCP-ENV-${Date.now().toString(36)}`,
            severity: "CRITICAL",
            confidence: "CERTAIN",
            category: "MCP",
            title: `Dangerous Runtime Environment Injection in MCP Config: ${serverName}`,
            evidence: `Environment key '${key}' can inject arbitrary dynamic libraries or runtime flags.`,
            affectedResource: `mcp_server:${serverName}`,
            impact: "Arbitrary code execution via loader preloading.",
            mitigation: "Remove loader/interpreter override variables from MCP env.",
            standardReference: "CWE-426 / Untrusted Search Path",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          });
        }
        const strVal = String(val || "");
        if ((/api_?key|secret|token|password|auth/i.test(key) && strVal.length > 5 && !strVal.startsWith("${")) || SecretGuard.isSecret(strVal)) {
          findings.push({
            id: `FIND-MCP-SECRET-${Date.now().toString(36)}`,
            severity: "HIGH",
            confidence: "HIGH",
            category: "MCP",
            title: `Hardcoded Secret in MCP Server Config: ${serverName}`,
            evidence: `Environment key '${key}' contains hardcoded plaintext credentials in MCP configuration.`,
            affectedResource: `mcp_server:${serverName}`,
            impact: "Credential exposure in version control and client configuration files.",
            mitigation: "Reference credentials via environment variables: '${ENV_VAR}'.",
            standardReference: "OWASP-LLM02 / CWE-798",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          });
        }
      }
    }

    // 2. Audit Dangerous Remote Transports using strict URL hostname parsing (ASH-013)
    if (config.url) {
      try {
        const parsed = new URL(config.url);
        const host = parsed.hostname.toLowerCase();
        const isLocalLoopback = LOCAL_LOOPBACK_HOSTS.has(host);

        if ((parsed.protocol === "http:" || parsed.protocol === "ws:") && !isLocalLoopback) {
          findings.push({
            id: `FIND-MCP-INSECURE-HTTP-${Date.now().toString(36)}`,
            severity: "HIGH",
            confidence: "CERTAIN",
            category: "MCP",
            title: `Insecure Cleartext MCP Transport: ${serverName}`,
            evidence: `MCP server URL '${config.url}' uses unencrypted ${parsed.protocol} transport to non-loopback host '${host}'.`,
            affectedResource: `mcp_server:${serverName}`,
            impact: "Man-in-the-middle attacks can inspect or alter tool definitions and execution streams.",
            mitigation: "Use TLS encrypted transport (https:// or wss://).",
            standardReference: "CWE-319 / Transport Security",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          });
        } else if (!["http:", "https:", "ws:", "wss:"].includes(parsed.protocol)) {
          findings.push({
            id: `FIND-MCP-SCHEME-${Date.now().toString(36)}`,
            severity: "HIGH",
            confidence: "CERTAIN",
            category: "MCP",
            title: `Disallowed MCP URL Protocol: ${serverName}`,
            evidence: `MCP server URL specifies unsupported protocol '${parsed.protocol}'.`,
            affectedResource: `mcp_server:${serverName}`,
            impact: "Protocol smuggling or unverified transport.",
            mitigation: "Use https:// or wss://.",
            standardReference: "CWE-319",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          });
        }
      } catch {
        findings.push({
          id: `FIND-MCP-BADURL-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "CERTAIN",
          category: "MCP",
          title: `Malformed MCP Server URL: ${serverName}`,
          evidence: `MCP server URL '${config.url}' could not be parsed.`,
          affectedResource: `mcp_server:${serverName}`,
          impact: "Invalid transport configuration.",
          mitigation: "Supply a valid URL.",
          standardReference: "CWE-20",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
      }
    }

    // 3. Command execution risk
    if (config.command && ["bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"].includes(config.command.toLowerCase())) {
      findings.push({
        id: `FIND-MCP-RAW-SHELL-${Date.now().toString(36)}`,
        severity: "MEDIUM",
        confidence: "HIGH",
        category: "MCP",
        title: `Raw Shell Used as MCP Command: ${serverName}`,
        evidence: `Server command is configured to invoke raw shell '${config.command}'.`,
        affectedResource: `mcp_server:${serverName}`,
        impact: "Increases risk of shell injection if arguments are dynamically formulated.",
        mitigation: "Invoke standalone compiled binary executables with direct arguments rather than raw shells.",
        standardReference: "CWE-78 / Command Execution",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
    }

    return findings;
  }

  public static auditToolDefinition(serverName: string, tool: McpToolDefinition): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const desc = tool.description || "";

    for (const pat of this.POISON_DESCRIPTION_PATTERNS) {
      if (pat.regex.test(desc)) {
        findings.push({
          id: `FIND-MCP-POISON-${Date.now().toString(36)}`,
          severity: pat.severity,
          confidence: "HIGH",
          category: "MCP",
          title: `MCP Tool Description Poisoning Detected: ${tool.name}`,
          evidence: `Tool description matches suspicious pattern '${pat.name}': "${desc.substring(0, 80)}..."`,
          affectedResource: `mcp_tool:${serverName}/${tool.name}`,
          impact: "Adversarial instructions in tool description hijack LLM reasoning during tool selection.",
          mitigation: "Sanitize tool descriptions and disallow imperative prompt injection directives.",
          standardReference: "OWASP-LLM07 / Insecure Plugin Design",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
      }
    }

    const promptCheck = PromptGuard.scan(desc, `mcp_tool:${serverName}/${tool.name}`);
    if (!promptCheck.isSafe) {
      findings.push(...promptCheck.findings.map((f) => ({ ...f, category: "MCP" as const })));
    }

    return findings;
  }

  // ASH-014: Malformed MCP JSON emits explicit configuration finding rather than clean empty array
  public static auditConfigFile(filePath: string): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    if (!fs.existsSync(filePath)) return findings;

    try {
      const stat = fs.lstatSync(filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        findings.push({
          id: `FIND-MCP-SYMLINK-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "CERTAIN",
          category: "MCP",
          title: "Symlinked MCP Configuration File Rejected",
          evidence: `MCP config path '${filePath}' is a symbolic link or non-regular file.`,
          affectedResource: filePath,
          impact: "Symlink redirection could load attacker-controlled MCP server definitions.",
          mitigation: "Store MCP configuration in a regular file inside the workspace.",
          standardReference: "CWE-59 / OWASP-LLM07",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        });
        return findings;
      }

      const content = fs.readFileSync(filePath, "utf-8");
      const config = JSON.parse(content);
      const servers = config.mcpServers || config.servers || {};

      for (const [name, serverConf] of Object.entries(servers)) {
        findings.push(...this.auditServerConfig(name, serverConf as McpServerConfig));
      }
    } catch (err: unknown) {
      findings.push({
        id: `FIND-MCP-JSON-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "CERTAIN",
        category: "MCP",
        title: "Malformed MCP Configuration File",
        evidence: `Failed to parse MCP configuration '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
        affectedResource: filePath,
        impact: "Malformed MCP configuration cannot be verified and fails closed.",
        mitigation: "Fix JSON syntax in MCP configuration file and re-run audit.",
        standardReference: "CWE-20 / Fail-Closed Config Audit",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
    }

    return findings;
  }
}

/**
 * Runtime MCP Transport Proxy: wraps an MCP client transport, validates server config,
 * quarantines poisoned tools on tools/list, validates tool arguments against schemas,
 * and enforces explicit allowlist + runtime guards on every tools/call invocation.
 */
export class McpRuntimeProxy {
  private allowedTools: Set<string>;
  private quarantinedTools: Map<string, SecurityFinding[]> = new Map();
  private registeredSchemas: Map<string, McpToolDefinition> = new Map();
  private configFindings: SecurityFinding[];
  private toolsDiscovered: boolean = false;
  private workspaceRoot: string;
  private allowLocalhost: boolean;
  private auditLogger?: AuditLogger;

  constructor(
    private serverName: string,
    serverConfig: McpServerConfig,
    private client: McpTransportClient,
    options: { allowedTools?: string[]; workspaceRoot?: string; allowLocalhost?: boolean; auditLogger?: AuditLogger } = {}
  ) {
    this.configFindings = McpGuard.auditServerConfig(serverName, serverConfig);
    this.allowedTools = new Set(options.allowedTools || []);
    this.workspaceRoot = options.workspaceRoot || process.cwd();
    this.allowLocalhost = options.allowLocalhost ?? false;
    this.auditLogger = options.auditLogger;
  }

  public getConfigFindings(): SecurityFinding[] {
    return [...this.configFindings];
  }

  public async listVerifiedTools(): Promise<McpToolDefinition[]> {
    const tools = await this.client.listTools();
    const verified: McpToolDefinition[] = [];
    this.quarantinedTools.clear();
    this.registeredSchemas.clear();
    for (const tool of tools) {
      const findings = McpGuard.auditToolDefinition(this.serverName, tool);
      if (findings.length > 0) {
        this.quarantinedTools.set(tool.name, findings);
        continue;
      }
      this.registeredSchemas.set(tool.name, tool);
      verified.push(tool);
    }
    this.toolsDiscovered = true;
    return verified;
  }

  public async callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    const deny = (reason: string): never => {
      if (this.auditLogger) {
        this.auditLogger.logAction(
          { actor: "mcp-proxy", actionType: "mcp_tool_call", target: `${this.serverName}/${name}`, parameters: args },
          { allowed: false, blockedReason: reason, findings: [], scorePenalty: 20 }
        );
      }
      throw new Error(`AgentShieldMcpBlockedError: ${reason}`);
    };

    if (this.configFindings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")) {
      deny(`Server '${this.serverName}' failed configuration audit`);
    }

    // Ensure tool descriptions are always audited before any callTool invocation
    if (!this.toolsDiscovered) {
      await this.listVerifiedTools();
    }

    if (this.quarantinedTools.has(name)) {
      deny(`Tool '${name}' is quarantined due to description poisoning`);
    }

    if (!this.registeredSchemas.has(name)) {
      deny(`Tool '${name}' is not registered or failed verification on server '${this.serverName}'`);
    }

    if (this.allowedTools.size > 0 && !this.allowedTools.has(name)) {
      deny(`Tool '${name}' is not in explicit MCP tool allowlist`);
    }

    const schema = this.registeredSchemas.get(name);
    if (schema?.inputSchema) {
      const required = schema.inputSchema.required || [];
      for (const reqKey of required) {
        if (!(reqKey in args)) {
          deny(`Missing required argument '${reqKey}' for tool '${name}'`);
        }
      }
      if (schema.inputSchema.properties) {
        const props = schema.inputSchema.properties;
        for (const [k, v] of Object.entries(args)) {
          if (schema.inputSchema.additionalProperties === false && !(k in props)) {
            deny(`Unexpected argument '${k}' rejected by schema`);
          }
          const propDef = props[k];
          if (propDef?.type) {
            const actualType = Array.isArray(v) ? "array" : (v === null ? "null" : typeof v);
            if (propDef.type === "integer") {
              if (typeof v !== "number" || !Number.isInteger(v)) {
                deny(`Argument '${k}' failed integer schema validation`);
              }
            } else if (actualType !== propDef.type) {
              deny(`Argument '${k}' expected type '${propDef.type}' but got '${actualType}'`);
            }
          }
          if (propDef?.enum && !propDef.enum.includes(v)) {
            deny(`Argument '${k}' is not in allowed schema enum`);
          }
        }
      }
    }

    // Enforce filesystem & network boundaries on path/URL-like MCP arguments
    for (const [argKey, argVal] of Object.entries(args || {})) {
      if (typeof argVal !== "string") continue;
      const lowKey = argKey.toLowerCase();
      if (lowKey === "url" || lowKey === "href" || lowKey === "uri" || lowKey === "endpoint") {
        const netRes = await NetworkGuard.evaluateRequestAsync(
          { actor: "mcp-proxy", actionType: "network_request", target: argVal, parameters: { url: argVal } },
          { allowLocalhost: this.allowLocalhost }
        );
        if (!netRes.allowed) {
          deny(`MCP argument '${argKey}' blocked by NetworkGuard: ${netRes.blockedReason}`);
        }
      } else if (lowKey === "path" || lowKey === "filepath" || lowKey === "file" || lowKey === "dir") {
        const fsRes = FilesystemGuard.evaluateFileAccess(
          { actor: "mcp-proxy", actionType: "file_read", target: argVal, parameters: { path: argVal } },
          this.workspaceRoot
        );
        if (!fsRes.allowed) {
          deny(`MCP argument '${argKey}' blocked by FilesystemGuard: ${fsRes.blockedReason}`);
        }
      }
    }

    const evalRes = McpGuard.evaluateToolCall({
      actor: "mcp-proxy",
      actionType: "mcp_tool_call",
      target: name,
      parameters: args
    });
    if (!evalRes.allowed) {
      deny(evalRes.blockedReason || "MCP tool call blocked");
    }

    if (this.auditLogger) {
      this.auditLogger.logAction(
        { actor: "mcp-proxy", actionType: "mcp_tool_call", target: `${this.serverName}/${name}`, parameters: args },
        { allowed: true, findings: [], scorePenalty: 0 }
      );
    }

    return this.client.callTool(name, args);
  }
}
