# Security Testing & Verification

## Automated Test Suites

Run the complete build + test suite:

```bash
npm test
```

Suites (`11` total, `85` tests):
- `tests/adversarial/red-team.test.ts` (5 tests)
- `tests/security-audit/comprehensive-audit-remediation.test.ts` (15 tests)
- `tests/security-audit/engineering-audit-remediation.test.ts` (7 tests)
- `tests/security-audit/independent-regression.test.ts` (18 tests covering `ASH-001`..`ASH-020` and resource bounds)
- `tests/security-audit/p0-p1-p2-hardening.test.ts` (10 tests covering P0/P1/P2 runtime enforcement, socket pinning, safe command execution, homoglyphs, entropy secrets, DOM/MCP proxy, HMAC logs, CSRF, and property-based fuzzing)
- `tests/security-audit/regression-audit.test.ts` (9 tests)
- `tests/unit/browser-guard.test.ts` (4 tests)
- `tests/unit/core.test.ts` (4 tests)
- `tests/unit/filesystem-network.test.ts` (4 tests)
- `tests/unit/prompt-guard.test.ts` (5 tests)
- `tests/unit/secrets-commands-approval.test.ts` (4 tests)
