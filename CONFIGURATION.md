# Configuration Guide

## Workspace Configuration (`.agentshield/config.json`)

For security (`ASH-019`), workspace-writable `.agentshield/config.json` is restricted to selecting the `profile` field only:

```json
{
  "version": "1.0.1",
  "profile": "strict"
}
```

Symlinked `.agentshield` directories or `config.json` files are rejected.

## Programmatic Host Configuration (`AgentShieldConfig`)

Privileged options such as `auditLogPath`, `auditHmacKey`, `auditFailClosed`, `approvalAuthenticator`, `approvalPersistencePath`, `approvalHmacKey`, `allowedExecutables`, and `maxDownloadBytes` must be supplied programmatically by the trusted host runtime.

### Policy Profiles
- `strict`: Default-deny for unknown action types; blocks private/loopback egress; requires authenticated approval for `financial_transfer`, `file_delete`, and software installs.
- `balanced`: Default-deny for unknown action types; enforces approval gates and private/metadata egress blocks.
- `dev`: Permits loopback (`127.0.0.1` / `localhost`) egress for local development while still enforcing `financial_transfer` approval and critical guards.
