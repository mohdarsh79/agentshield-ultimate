export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL";

export type Confidence = "CERTAIN" | "HIGH" | "MEDIUM" | "LOW";

export type SecurityCategory = 
  | "CREDENTIAL"
  | "PROMPT_INJECTION"
  | "BROWSER"
  | "FILESYSTEM"
  | "NETWORK"
  | "COMMAND"
  | "MCP"
  | "SKILL"
  | "DOWNLOAD"
  | "SUPPLY_CHAIN"
  | "CONFIGURATION"
  | "APPROVAL";

export type PolicyProfile = "strict" | "balanced" | "dev";

export interface SecurityFinding {
  id: string;
  severity: Severity;
  confidence: Confidence;
  category: SecurityCategory;
  title: string;
  evidence: string;
  affectedResource: string;
  impact: string;
  mitigation: string;
  standardReference: string;
  remediationStatus: "OPEN" | "REMEDIATED" | "IGNORED" | "ACTION_REQUIRED";
  timestamp: string;
}

export interface SecurityEvaluationResult {
  allowed: boolean;
  blockedReason?: string;
  requiresApproval?: boolean;
  approvalToken?: string;
  approvalRequest?: unknown;
  findings: SecurityFinding[];
  scorePenalty: number;
  pinnedAddresses?: string[];
}

export interface AgentActionContext {
  actionType: "file_read" | "file_write" | "file_delete" | "command_execute" | "browser_click" | "browser_navigate" | "browser_fill_form" | "network_request" | "mcp_tool_call" | "download" | "financial_transfer" | string;
  actor: string;
  target: string;
  parameters?: Record<string, unknown>;
  approvalToken?: string;
}

export interface PolicyRule {
  id: string;
  name: string;
  category: SecurityCategory;
  severity: Severity;
  description: string;
  enforceAction: "block" | "require_approval" | "warn";
  evaluate: (ctx: AgentActionContext) => { matched: boolean; details?: string };
}

export interface ScanCoverageInfo {
  filesInspected: number;
  filesSkipped: number;
  durationMs: number;
  scannersActive: string[];
  scannersUnavailable?: string[];
}

export interface AssuranceAssessment {
  overallAssurance: "UNVERIFIED" | "PARTIAL_STATIC" | "HARDENED_RUNTIME";
  detectionCoverage: number;
  enforcementCoverage: string[];
  unverifiedCapabilities: string[];
  deduplicatedFindings: number;
  rawFindings: number;
  actionRequiredCount: number;
  coveragePenaltyApplied: number;
}

export interface SecurityScoreReport {
  timestamp: string;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F" | string;
  totalFindings: number;
  findings: SecurityFinding[];
  bySeverity: Record<Severity, number>;
  byCategory: Record<SecurityCategory, number>;
  categoryScores?: Record<SecurityCategory, number>;
  coverage?: ScanCoverageInfo;
  assurance?: AssuranceAssessment;
}

export interface ApprovalAuthenticatorContext {
  requestId: string;
  actor: string;
  actionType: string;
  target: string;
  parametersHash: string;
  reason: string;
  approved: boolean;
  claimedApprover?: string;
  credential?: unknown;
}

export interface ApprovalAuthenticationResult {
  authenticated: boolean;
  approverId: string;
  method?: string;
  reason?: string;
}

export type ApprovalAuthenticator = (
  ctx: ApprovalAuthenticatorContext
) => ApprovalAuthenticationResult | Promise<ApprovalAuthenticationResult>;

export interface AgentShieldConfig {
  workspaceRoot?: string;
  auditLogPath?: string;
  auditHmacKey?: string | Buffer;
  auditFailClosed?: boolean;
  profile?: PolicyProfile;
  defaultApprovalTtlSeconds?: number;
  approvalAuthenticator?: ApprovalAuthenticator;
  approvalPersistencePath?: string;
  approvalHmacKey?: string | Buffer;
  allowedExecutables?: string[];
  maxDownloadBytes?: number;
}

export type CategoryScores = Record<SecurityCategory, number>;
