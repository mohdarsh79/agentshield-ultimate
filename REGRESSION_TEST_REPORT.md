# AgentShield Ultimate — Regression Test Report

**Audit date:** 2026-11-25  
**Final outcome:** **85 passed / 0 failed / 0 skipped across 11 suites**

## Regression Suites Added & Verified

1. `tests/security-audit/independent-regression.test.ts` (18 tests):
   - Covers `ASH-001` through `ASH-020`, restart approval downgrade, CLI `init` preservation and symlink refusal, and bounded 1 MiB / 10 MiB / 50 MiB input limits.
2. `tests/security-audit/p0-p1-p2-hardening.test.ts` (10 tests):
   - Covers default-deny unknown actions, fail-closed uninitialized adapters, `SafeFileBroker` descriptor checks and `.agentshield` tamper resistance, `NetworkGuard.executePinnedRequest` real local HTTP socket pinning and SSRF redirect blocking, `CommandGuard.executeSafeCommand` `shell: false` allowlist & env sanitization, async IdP approval & cancellation, Cyrillic homoglyphs & quoted educational prompts, PostgreSQL/webhook/high-entropy secret detection, `BrowserGuard` DOM script/snapshot checks & `McpRuntimeProxy` quarantine/schema enforcement, `HMAC_SHA256` audit verification, `RiskEngine` coverage caps, Dashboard CSRF & logout revocation, and 120-iteration property-based fuzzing + 20-way concurrency.

## Reproduction Commands (Verified)

```bash
npm run clean
npm run typecheck
npm run lint
npm test
node dist/src/cli/index.js version
node dist/src/cli/index.js red-team
npm audit --json
npm pack --dry-run --json
```

All commands exited with status `0` on Node.js `v22.20.0` (Windows).
