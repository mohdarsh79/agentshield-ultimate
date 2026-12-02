# API Reference

## Class: `AgentShield`

```typescript
import { AgentShield } from "agentshield-ultimate";

const shield = new AgentShield({
  profile: "strict",
  workspaceRoot: process.cwd(),
  approvalAuthenticator: async ({ requestId, actor, actionType, target, approved }) => ({
    authenticated: true,
    approverId: "verified-operator@example.com",
    method: "sso"
  })
});
```

### Core Methods
- `interceptAction(ctx)`: Synchronous guard + policy + approval evaluation (denies hostname `network_request` URLs synchronously).
- `interceptActionAsync(ctx)`: Asynchronous evaluation with controlled DNS resolution for `network_request`.
- `readFileProtected(actor, targetPath, approvalToken?)`: Policy-gated `SafeFileBroker.readFile`.
- `writeFileProtected(actor, targetPath, content, approvalToken?)`: Policy-gated `SafeFileBroker.writeFile`.
- `fetchProtected(actor, url, options?, approvalToken?)`: Policy-gated `NetworkGuard.executePinnedRequest` with socket-level IP pinning and redirect revalidation.
- `executeCommandProtected(req, approvalToken?)`: Policy-gated `CommandGuard.executeSafeCommand` (`shell: false`, executable allowlist).
- `scanPrompt(text, contextName?)`: `PromptGuard.scan` (1 MiB limit).
- `scanSecret(text, resourceName?)`: `SecretGuard.scanAndRedact` (10 MiB limit).
- `scanWorkspace()`: `WorkspaceScanner.scan` returning `SecurityScoreReport` with `coverage` and `assurance`.

### Additional Exported Security Primitives
- `SafeFileBroker` (`src/filesystem-guard`)
- `NetworkGuard.executePinnedRequest` (`src/network-guard`)
- `CommandGuard.executeSafeCommand` (`src/command-guard`)
- `PromptGuard.encapsulateUntrusted` (`src/prompt-guard`)
- `BrowserGuard.evaluateDomSnapshot`, `BrowserGuard.evaluateRedirectChain`, `BrowserGuard.createDomGuardScript` (`src/browser-guard`)
- `McpRuntimeProxy` (`src/mcp-guard`)
