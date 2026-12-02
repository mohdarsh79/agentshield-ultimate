# AgentShield Ultimate — Test Coverage Report

**Audit date:** 2026-11-25  
**Final suite:** **94 tests / 12 suites — 94 passed, 0 failed, 0 skipped**

## Executed Test Suites

| Test file / suite | Tests | Passed | Failed | Skipped |
|---|---:|---:|---:|---:|
| `tests/adversarial/red-team.test.ts` | 5 | 5 | 0 | 0 |
| `tests/security-audit/comprehensive-audit-remediation.test.ts` | 15 | 15 | 0 | 0 |
| `tests/security-audit/engineering-audit-remediation.test.ts` | 7 | 7 | 0 | 0 |
| `tests/security-audit/final-independent-verification.test.ts` | 9 | 9 | 0 | 0 |
| `tests/security-audit/independent-regression.test.ts` | 18 | 18 | 0 | 0 |
| `tests/security-audit/p0-p1-p2-hardening.test.ts` | 10 | 10 | 0 | 0 |
| `tests/security-audit/regression-audit.test.ts` | 9 | 9 | 0 | 0 |
| `tests/unit/browser-guard.test.ts` | 4 | 4 | 0 | 0 |
| `tests/unit/core.test.ts` | 4 | 4 | 0 | 0 |
| `tests/unit/filesystem-network.test.ts` | 4 | 4 | 0 | 0 |
| `tests/unit/prompt-guard.test.ts` | 5 | 5 | 0 | 0 |
| `tests/unit/secrets-commands-approval.test.ts` | 4 | 4 | 0 | 0 |
| **Total** | **94** | **94** | **0** | **0** |

## Verification Commands Executed

| Command / Check | Result | Evidence |
|---|---|---|
| `npm run clean` | PASS | Removed `dist/` prior to build and test |
| `npm run typecheck` | PASS | `tsc --noEmit` exited 0 |
| `npm run lint` | PASS | `scripts/lint.js` inspected 36 source files, 0 errors |
| `npm test` | PASS | Built `dist/` then executed 85 tests across 11 suites (0 failures, 0 skipped) |
| `node dist/src/cli/index.js version` | PASS | `AgentShield Ultimate v1.0.1` |
| `node dist/src/cli/index.js red-team` | PASS | `13 / 13` scenarios passed |
| CLI `init`, `scan --json`, `scan --sarif`, `fix`, `integrations`, `threat-model` | PASS | Executed in disposable temp workspace; JSON parsed, SARIF 2.1.0 parsed, `fix` reported 1 action / 0 fully remediated |
| `npm audit --json` | PASS | 0 vulnerabilities (`prod: 1, dev: 3`) |
| `npm pack --dry-run --json` | PASS | 114 files packaged |

## Remaining Coverage Boundaries

- Native OS container/namespace sandboxing, Linux/macOS cross-OS execution, and external live Playwright browser / external OIDC IdP integration are outside this single-host Node.js test environment and remain explicitly documented as external integration boundaries.
- Windows unprivileged file-symlink creation (`symlinkSync(..., "file")`) raises `EPERM` without elevated privileges; directory junction symlinks (`"junction"`) were exercised directly in the test suite.
