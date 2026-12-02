# AgentShield Ultimate: Threat Model

**Version**: 1.0.1  
**Taxonomies**: STRIDE, OWASP Top 10 for LLMs, MITRE ATLAS

## Trust Boundaries & Current Enforcement Scope

1. **Untrusted External Inputs -> `PromptGuard` & `SecretGuard`**:
   - Mitigations: Unicode bidi/zero-width removal, homoglyph normalization, Base64 inspection, nonce-tagged `encapsulateUntrusted` envelopes, 1 MiB prompt cap, 10 MiB secret cap.
   - Residual risk: Lexical/structural checks do not eliminate semantic prompt injection.
2. **Agent Actions -> `PolicyEngine` & `AgentShield` Capability Brokers**:
   - Mitigations: Default-deny for unknown action types; `SafeFileBroker` (`lstat` + `O_NOFOLLOW` + inode verification); `CommandGuard.executeSafeCommand` (`shell: false`, allowlist, sanitized env); `NetworkGuard.executePinnedRequest` (DNS validation + socket-level IP pinning + redirect revalidation).
   - Residual risk: Unbrokered calls made directly by an agent process outside the SDK/brokers are not intercepted without an OS/container sandbox.
3. **Browser & MCP Integrations -> `BrowserGuard` & `McpRuntimeProxy`**:
   - Mitigations: `BrowserGuard` validates URLs, `href` destinations, DOM snapshots, redirect chains, and provides `createDomGuardScript` for Playwright/Puppeteer/CDP pages. `McpRuntimeProxy` quarantines poisoned tools and validates schemas/arguments on `tools/call`.
   - Residual risk: Uninstrumented external browsers and unmanaged MCP clients are outside runtime visibility.
4. **High-Impact Actions -> `ApprovalEngine`**:
   - Mitigations: Fail-closed `ApprovalAuthenticator`, cryptographic context binding, single-use atomic consumption, optional HMAC persistence with restart downgrade.
   - Residual risk: Host runtime must supply a genuinely authenticated human identity provider.
