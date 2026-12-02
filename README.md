# AgentShield Ultimate

<p align="left">
  <a href="https://www.npmjs.com/package/agentshield-ultimate"><img src="https://img.shields.io/npm/v/agentshield-ultimate?style=flat-square&color=blue" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/agentshield-ultimate"><img src="https://img.shields.io/npm/l/agentshield-ultimate?style=flat-square&color=green" alt="License" /></a>
  <a href=".github/SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy%20Active-brightgreen?style=flat-square" alt="Security Policy" /></a>
  <a href="ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-Application%20SDK%20%2B%20Brokers-blue?style=flat-square" alt="Architecture" /></a>
  <a href="SECURITY_TESTING.md"><img src="https://img.shields.io/badge/Tests-94%20Passing-success?style=flat-square" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen?style=flat-square" alt="Node Engine" />
</p>

> **Application-Level AI Agent Security SDK, Capability Brokers, and Static Workspace Auditor**

AgentShield Ultimate provides:
1. **Universal AI Agent Security Skill** (`skills/agentshield-ultimate/SKILL.md`): Advisory behavioral guidance for coding assistants.
2. **TypeScript Policy SDK & Capability Brokers** (`src/`): Application-level guards, descriptor-checked file broker (`SafeFileBroker`), socket-pinned HTTP client (`NetworkGuard.executePinnedRequest`), allowlisted `shell: false` command executor (`CommandGuard.executeSafeCommand`), MCP transport proxy (`McpRuntimeProxy`), and fail-closed human approval engine (`ApprovalEngine`).

> **Important Security Boundary Notice**: AgentShield Ultimate is a Node.js/TypeScript SDK and CLI. It does **not** install an OS kernel sandbox, mount namespace, or global syscall interceptor. Unbrokered side effects executed directly by an agent process outside AgentShield wrappers/brokers are not intercepted. Production deployments must pair AgentShield with OS/container isolation and a trusted host runtime.

---

## Implemented Capabilities & Limitations

- **Approval Engine (`ApprovalEngine`)**: Requires an explicit host `ApprovalAuthenticator` (fails closed if absent), binds SHA-256 context digests to actor, actionType, target, recursive sorted parameters, and reason, enforces single-use atomic consumption, supports cancellation, and requires an out-of-band `>= 32`-byte HMAC key when persistence is enabled (downgrading unconsumed `APPROVED` requests to `PENDING` on restart).
- **Filesystem Guard & File Broker (`FilesystemGuard`, `SafeFileBroker`)**: Rejects traversal, null bytes, UNC paths, Windows ADS colons, reserved device names, `.agentshield` config tampering, and symlink/dangling-symlink escapes via segment-by-segment `lstatSync` checks. `SafeFileBroker` uses `O_NOFOLLOW` (where supported) and `lstat`/`fstat` inode matching. *Limitation: OS/container mount isolation is still required for kernel-level TOCTOU elimination.*
- **Network Guard & Socket Pinning (`NetworkGuard`)**: Blocks disallowed schemes, proxies, loopback, RFC-1918, CGNAT, multicast, reserved, link-local, cloud metadata, and IPv4-mapped IPv6 addresses. Synchronous `evaluateRequest` fails closed on hostnames; `evaluateRequestAsync` resolves DNS with fail-closed error/empty checks; `executePinnedRequest` pins resolved IPs at the socket connection, preserves TLS SNI/cert verification, and revalidates every redirect hop.
- **Command Guard & Safe Executor (`CommandGuard`)**: Lexical command classifier plus `executeSafeCommand` enforcing `shell: false`, explicit executable allowlist (default-deny), blocked shell/script extensions, interpreter flag checks, workspace-confined `cwd`, sanitized `env`, and timeouts.
- **Prompt Guard (`PromptGuard`)**: Pattern, Unicode bidi/zero-width, Cyrillic/Greek homoglyph, Base64, fake system marker, and quoted-educational context checks, plus `encapsulateUntrusted` nonce envelopes and a 1 MiB input cap. *Limitation: Not a semantic prompt-injection proof.*
- **Secret Guard (`SecretGuard`)**: Detects and redacts 18 credential/DB-URI/PEM/webhook/OAuth pattern families plus Shannon entropy-assisted detection (`calculateEntropy`) with a 10 MiB input cap; redacts `AuditLogger` and `SecurityReporter` fields.
- **Browser Guard (`BrowserGuard`)**: Validates URLs, click `href` destinations, DOM snapshots, redirect chains, and exports an injectable DOM interception script (`createDomGuardScript`) for Playwright/Puppeteer/CDP pages. *Limitation: Node-only usage does not automatically hook live browser tabs without injecting the script.*
- **MCP Guard & Runtime Proxy (`McpGuard`, `McpRuntimeProxy`)**: Audits MCP configs (exact hostname loopback checks, malformed JSON reporting), tool descriptions, and provides `McpRuntimeProxy` to quarantine poisoned tools and enforce schemas/allowlists on `tools/call`. *Limitation: External unmanaged MCP clients are not intercepted automatically.*
- **Audit Logging (`AuditLogger`)**: Supports `HMAC_SHA256` authenticated hash-chained JSONL logs when configured with a `>= 32`-byte `hmacKey` (explicitly reporting `UNKEYED_SHA256` / `authenticated: false` when unkeyed), secret redaction, symlink checks, and rotation retention.
- **Dashboard (`DashboardServer`)**: Localhost-only (`127.0.0.1`), timing-safe token auth, `HttpOnly`/`SameSite=Strict` cookies, 30-minute default TTL expiry, session revocation, CSRF validation, and HTML escaping.

---

## Quick Start

```bash
npm ci
npm test
npm run typecheck
npm run lint
npm run build
```

### CLI Commands

```bash
agentshield init
agentshield scan [--json|--sarif|--md]
agentshield red-team
agentshield fix
agentshield threat-model
agentshield integrations
agentshield policy <strict|balanced|dev>
agentshield dashboard [port]
agentshield version
```

---

## Supported Agent Integrations

| Agent | Integration Status | Notes |
| :--- | :--- | :--- |
| **Claude Code** | `SDK_WRAPPER` | Requires host tool-call integration (`wrapToolExecution` / `executeProtected`) |
| **Cursor** | `SDK_WRAPPER` | Runtime wrapper only; unbrokered host actions are not intercepted |
| **OpenAI Codex** | `SDK_WRAPPER` | Function-call wrapper; requires host integration |
| **LangChain / LlamaIndex** | `UNIMPLEMENTED_NATIVE` | Use `wrapToolExecution` wrapper |
| **GitHub Copilot / Windsurf** | `INSTRUCTIONS_ONLY` | Advisory workspace instructions only |

---

## Documentation

- [Architecture Specification](ARCHITECTURE.md)
- [Security Design](SECURITY_DESIGN.md)
- [Threat Model (STRIDE)](THREAT_MODEL.md)
- [API Reference](API.md)
- [CLI Reference](CLI.md)
- [Configuration Guide](CONFIGURATION.md)
- [Security Testing](SECURITY_TESTING.md)
- [Production Readiness Report](PRODUCTION_READINESS_REPORT.md)

## License

MIT License. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [ATTRIBUTION.md](ATTRIBUTION.md).
