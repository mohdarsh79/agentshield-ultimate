# AgentShield Ultimate: Architecture Specification

**Project**: AgentShield Ultimate (`agentshield-ultimate`)  
**Version**: 1.0.1  
**Architecture Type**: Application-Level Policy SDK, Capability Brokers, and Static Auditor  
**Platform**: Node.js >= 20.0.0 / TypeScript (CommonJS)

---

## 1. Enforcement Architecture & Trust Boundaries

AgentShield Ultimate operates as an in-process TypeScript SDK and CLI with explicit capability brokers. It does **not** replace OS-level sandboxing (containers, seccomp, mount namespaces, AppContainer, or network firewalls).

- **Default-Deny Policy Gate (`PolicyEngine`)**: Rejects unrecognized `actionType` values by default, ignores caller-supplied bypass flags, and fails closed on rule evaluation exceptions.
- **Mandatory Brokered Execution (`AgentShield.*Protected`, `SafeFileBroker`, `NetworkGuard.executePinnedRequest`, `CommandGuard.executeSafeCommand`, `McpRuntimeProxy`)**: Performs security evaluation and approval verification immediately prior to executing the underlying bounded I/O operation.
- **Advisory vs Enforced**: Direct calls to `fs`, `child_process`, `http`, or `fetch` outside AgentShield brokers/wrappers are **not** intercepted by the SDK.

---

## 2. Subsystems

### 2.1 Core (`src/core/`)
- `PolicyEngine`: Validates policy profiles (`strict`, `balanced`, `dev`), enforces default-deny for unknown actions, and gates `financial_transfer`, `file_delete`, and package install actions.
- `RiskEngine`: Computes deterministic severity-weighted scores (`0–100`), deduplicates identical active findings, keeps `ACTION_REQUIRED` findings active, and calculates an `AssuranceAssessment` reflecting static scanner coverage and unverified runtime boundaries.
- `AuditLogger`: Redacts secrets before hashing, chains SHA-256 records, supports keyed `HMAC_SHA256` authentication when a `>= 32`-byte key is supplied (marking unkeyed logs `authenticated: false`), rejects symlinked paths, and enforces bounded log rotation.
- `EventBus`: Publishes findings and evaluation events.

### 2.2 Runtime & Perimeter Guards
- `FilesystemGuard` & `SafeFileBroker`: Multi-decode traversal checks, null/UNC/ADS/reserved-device blocks, `.agentshield` tamper protection, segment-by-segment `lstatSync` symlink checks (including dangling symlinks), and `O_NOFOLLOW` + `lstat`/`fstat` inode matching.
- `NetworkGuard`: Comprehensive IPv4/IPv6/IPv4-mapped IPv6 checks, sync hostname denial, fail-closed async DNS resolution, and `executePinnedRequest` socket-level IP pinning with TLS SNI preservation and hop-by-hop redirect revalidation.
- `CommandGuard`: Lexical destructive/chaining checks plus `executeSafeCommand` (`shell: false`, executable allowlist, blocked shell/script extensions, interpreter flag restrictions, `cwd` confinement, sanitized `env`, timeout & output bounds).
- `PromptGuard`: Unicode bidi/zero-width stripping, Cyrillic/Greek confusable normalization, Base64 decoding, fake system delimiter checks, quoted educational classification, `encapsulateUntrusted` nonce envelopes, and 1 MiB input cap.
- `SecretGuard`: 18 pattern families (cloud keys, DB URIs, PEM keys, webhooks, OAuth, JWTs) + Shannon entropy detection (`calculateEntropy`) and 10 MiB input cap.
- `BrowserGuard`: URL/scheme/homograph/open-redirect checks, click `href` validation, DOM snapshot & redirect-chain inspection, and injectable DOM guard script generation (`createDomGuardScript`).
- `McpGuard` & `McpRuntimeProxy`: Config & URL parsing, malformed JSON reporting, tool poisoning quarantine, schema validation, and runtime `tools/call` enforcement.
- `DownloadGuard`: Executable extension & magic-byte checks, 50 MiB file cap, symlink rejection, and `package.json` lifecycle script auditing (`prepare`, `preinstall`, `install`, `postinstall`, etc.).

### 2.3 Governance & Tooling
- `ApprovalEngine`: Requires explicit host `ApprovalAuthenticator`, recursive canonical JSON parameter/actor/reason binding, timing-safe comparison, atomic single-use consumption, cancellation, and optional HMAC-authenticated persistence that downgrades `APPROVED` to `PENDING` on restart.
- `RemediationEngine`: Safely appends `.env` ignore entries with workspace-confined backup/rollback while leaving `.env` and MCP secret findings `ACTION_REQUIRED`.
- `DashboardServer`: Localhost-only server with timing-safe token auth, 30-minute TTL, revocation, CSRF protection, strict `Host` validation, and HTML escaping.
- `WorkspaceScanner` & `SecurityReporter`: Bounded static scanning with honest `scannersActive` / `scannersUnavailable` reporting and redacted JSON, SARIF 2.1.0, Markdown, and ANSI outputs.
