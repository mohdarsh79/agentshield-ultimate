# AgentShield Ultimate: Security Design Specification

**Version**: 1.0.1

## 1. Security Invariants

1. **Fail-Closed Defaults**: Missing `ApprovalAuthenticator`, invalid policy profiles, DNS failures/empty answers, malformed MCP/package configs, symlinked config/audit/persistence paths, and evaluator exceptions fail closed.
2. **Default-Deny Action Taxonomy**: Unknown `actionType` values are denied by `PolicyEngine`.
3. **No Secret Leakage**: `SecretGuard.scanAndRedact` is applied to audit log fields (`actor`, `target`, `blockedReason`) and reporter evidence/resource strings.
4. **Honest Enforcement Boundaries**: Application-level SDK checks are explicitly distinguished from brokered operations and OS/container isolation.

## 2. Risk Scoring & Assurance

- Weights: `CRITICAL = 25`, `HIGH = 15`, `MEDIUM = 5`, `LOW = 1`, `INFORMATIONAL = 0`.
- Active statuses: `OPEN` and `ACTION_REQUIRED` both count against score and grade. Only `REMEDIATED` or `IGNORED` exclude a finding from active penalty.
- Deduplication: Identical active findings (`category|title|affectedResource`) are deduplicated before summing penalty, while `rawFindings` remains visible.
- Coverage & Assurance: When scan coverage is provided, missing required static scanners (`SkillScanner`, `McpGuard`, `DownloadGuard`, `SecretGuard`) or zero inspected files reduce score and cap grade, and `assurance` surfaces `overallAssurance`, `detectionCoverage`, `enforcementCoverage`, and `unverifiedCapabilities`.

## 3. Approval Protocol

- `ApprovalEngine` never loads workspace-writable `.agentshield/approvals.json`.
- Resolution requires an explicit `ApprovalAuthenticator` callback (sync or async via `resolveRequestAsync`).
- Digests bind `actor`, `actionType`, `target`, recursive key-sorted `parameters`, and `reason`.
- Verification atomically transitions `APPROVED` -> `CONSUMED`.
- Optional persistence requires an out-of-band `>= 32`-byte HMAC key and downgrades restored `APPROVED` requests to `PENDING` across restarts.
