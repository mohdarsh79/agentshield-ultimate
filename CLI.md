# CLI Reference

The `agentshield` CLI operates on the current working directory (`process.cwd()`).

## Commands

- `agentshield init`: Creates `.agentshield/config.json` with `strict` profile if absent; preserves existing configuration and refuses symlinked `.agentshield` / `config.json` paths.
- `agentshield scan [--json|--sarif|--md]`: Runs static workspace scan and outputs ANSI, JSON, SARIF 2.1.0, or Markdown (redacting detected secrets).
- `agentshield audit` / `checkup`: Displays workspace security posture report.
- `agentshield threat-model`: Prints trust boundaries and enforcement scope.
- `agentshield red-team`: Executes 13 deterministic local adversarial guard scenarios.
- `agentshield fix`: Applies safe preventive actions (e.g., `.gitignore` rules for `.env` with backup) while preserving `ACTION_REQUIRED` status on unresolved risks.
- `agentshield policy [strict|balanced|dev]`: Views or atomically updates `.agentshield/config.json` `profile` (refusing symlinked paths).
- `agentshield integrations`: Lists agent adapter support levels truthfully (`SDK_WRAPPER`, `INSTRUCTIONS_ONLY`, `UNIMPLEMENTED_NATIVE`).
- `agentshield dashboard [port]`: Starts localhost-only authenticated dashboard with 30-minute default session TTL and CSRF protection.
- `agentshield version`: Prints installed package version.
