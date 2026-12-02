#!/usr/bin/env node

import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { AgentShield } from "../sdk";
import { SecurityReporter } from "../reporting";
import { DashboardServer } from "../dashboard";
import { UniversalAgentAdapterRegistry } from "../adapters";
import { RedTeamRunner } from "../red-team";

const args = process.argv.slice(2);
const command = args[0] || "help";

function getPackageVersion(): string {
  try {
    const pkgPath = path.resolve(__dirname, "..", "..", "..", "package.json");
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
      if (pkg && typeof pkg.version === "string") return pkg.version;
    }
  } catch {
    // Fallback below
  }
  return "1.0.1";
}

function assertSafeConfigDirAndFile(configDir: string, configPath?: string): void {
  if (fs.existsSync(configDir)) {
    const dirStat = fs.lstatSync(configDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new Error(`Refusing to write configuration inside symlinked or non-directory path: ${configDir}`);
    }
  }
  if (configPath && fs.existsSync(configPath)) {
    const fileStat = fs.lstatSync(configPath);
    if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
      throw new Error(`Refusing to write configuration to symlinked or non-regular file: ${configPath}`);
    }
  }
}

function writeConfigAtomic(configDir: string, configPath: string, data: Record<string, unknown>): void {
  if (!fs.existsSync(configDir)) {
    fs.mkdirSync(configDir, { recursive: true });
  }
  assertSafeConfigDirAndFile(configDir, configPath);
  const tmpPath = `${configPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf-8");
  fs.renameSync(tmpPath, configPath);
}

async function runCli(): Promise<void> {
  const version = getPackageVersion();
  const shield = new AgentShield({ workspaceRoot: process.cwd() });

  switch (command) {
    case "version":
    case "-v":
    case "--version": {
      console.log(`AgentShield Ultimate v${version}`);
      break;
    }

    case "init": {
      console.log("\n[+] Initializing AgentShield Ultimate in current workspace...");
      const configDir = path.join(process.cwd(), ".agentshield");
      const configPath = path.join(configDir, "config.json");
      assertSafeConfigDirAndFile(configDir, configPath);

      if (fs.existsSync(configPath)) {
        console.log("[i] Existing .agentshield/config.json preserved (not overwritten).");
        console.log("[✓] AgentShield Ultimate configuration verified.\n");
        break;
      }

      const configTemplate = {
        version,
        profile: "strict"
      };
      writeConfigAtomic(configDir, configPath, configTemplate);
      console.log("[✓] Created .agentshield/config.json with strict zero-trust profile.");
      console.log("[✓] AgentShield Ultimate initialized successfully.\n");
      break;
    }

    case "scan": {
      const isMachineOutput = args.includes("--json") || args.includes("--sarif");
      if (isMachineOutput) {
        process.stderr.write("[*] Running comprehensive AgentShield multi-vector workspace scan...\n");
      } else {
        console.log("\n[*] Running comprehensive AgentShield multi-vector workspace scan...");
      }

      const report = shield.scanWorkspace();
      const format = args.includes("--json") ? "json" : args.includes("--sarif") ? "sarif" : args.includes("--md") ? "md" : "ansi";

      if (format === "json") {
        process.stdout.write(SecurityReporter.toJson(report) + "\n");
      } else if (format === "sarif") {
        process.stdout.write(SecurityReporter.toSarif(report) + "\n");
      } else if (format === "md") {
        process.stdout.write(SecurityReporter.toMarkdown(report) + "\n");
      } else {
        process.stdout.write(SecurityReporter.toAnsi(report) + "\n");
      }
      break;
    }

    case "audit":
    case "checkup": {
      console.log("\n[*] Auditing runtime configuration & action history...");
      const report = shield.scanWorkspace();
      console.log(SecurityReporter.toAnsi(report));
      break;
    }

    case "threat-model": {
      const profile = shield.policyEngine.getProfile();
      console.log("\n=======================================================");
      console.log(" AGENTSHIELD ULTIMATE THREAT MODEL & TRUST BOUNDARIES");
      console.log("=======================================================");
      console.log(` Active Policy Profile : ${profile.toUpperCase()}`);
      console.log(" Standard Taxonomies   : STRIDE, MITRE ATLAS, OWASP LLM Top 10");
      console.log("-------------------------------------------------------");
      console.log(" Trust Boundary 1: Untrusted Inputs -> LEXICAL + ENCAPSULATION");
      console.log("   - Checked by: PromptGuard (pattern + confusable + base64 checks; not semantic proof)");
      console.log(" Trust Boundary 2: Host Filesystem & Commands -> APPLICATION POLICY + BROKERS");
      console.log("   - Checked by: FilesystemGuard / SafeFileBroker (lstat + fd checks; OS sandbox still required)");
      console.log("   - Checked by: CommandGuard / SafeCommandExecutor (allowlist + shell:false)");
      console.log(" Trust Boundary 3: Network Egress & Browser -> PREFLIGHT + PINNED CLIENT");
      console.log("   - Enforced by: NetworkGuard (DNS preflight; executePinnedRequest pins socket IP & TLS SNI)");
      console.log("   - Checked by: BrowserGuard (URL/DOM snapshot checks; live page requires injected DOM script)");
      console.log(" Trust Boundary 4: High-Risk & Financial Operations -> APPROVAL-GATED");
      console.log("   - Enforced by: ApprovalEngine (fail-closed host authenticator + HMAC persistence + single-use)");
      console.log("=======================================================\n");
      break;
    }

    case "red-team": {
      console.log("\n[*] Executing live adversarial red-team test suite against active guards...");
      const runner = new RedTeamRunner();
      const summary = await runner.runSuite();

      for (const res of summary.results) {
        const tag = res.passed ? "[PASS]" : "[FAIL]";
        console.log(` ${tag} (${res.category.padEnd(16)}) ${res.name} [${res.durationMs}ms]`);
        if (!res.passed) {
          console.log(`        Details: ${res.details}`);
        }
      }
      console.log(`-------------------------------------------------------`);
      console.log(` Total Scenarios: ${summary.totalScenarios} | Passed: ${summary.passedScenarios} | Failed: ${summary.failedScenarios}`);
      console.log(` Live Defense Verification Rate: ${summary.verificationRate}%\n`);
      if (summary.failedScenarios > 0) {
        process.exitCode = 1;
      }
      break;
    }

    case "fix": {
      console.log("\n[*] Running automated transactional remediation...");
      const report = shield.scanWorkspace();
      const res = shield.remediationEngine.remediate(report.findings, process.cwd());
      console.log(`[✓] Recorded ${res.actionsTaken.length} remediation action(s); ${res.remediatedCount} finding(s) fully remediated.`);
      for (const act of res.actionsTaken) {
        console.log(`    - ${act}`);
      }
      console.log(`[✓] Backup snapshot preserved in: ${res.backupDir}\n`);
      break;
    }

    case "policy": {
      const newProfile = args[1] as "strict" | "balanced" | "dev";
      if (newProfile && ["strict", "balanced", "dev"].includes(newProfile)) {
        shield.policyEngine.setProfile(newProfile);

        const configDir = path.join(process.cwd(), ".agentshield");
        const configPath = path.join(configDir, "config.json");
        assertSafeConfigDirAndFile(configDir, configPath);

        let currentConfig: Record<string, unknown> = {};
        if (fs.existsSync(configPath)) {
          try {
            currentConfig = JSON.parse(fs.readFileSync(configPath, "utf-8"));
          } catch {
            currentConfig = {};
          }
        }
        currentConfig.profile = newProfile;
        writeConfigAtomic(configDir, configPath, currentConfig);

        console.log(`\n[✓] Switched and persisted active policy profile to: ${newProfile}\n`);
      } else {
        console.log(`\nCurrent Policy Profile: ${shield.policyEngine.getProfile()}`);
        console.log("Available profiles: strict | balanced | dev\n");
      }
      break;
    }

    case "integrations": {
      console.log("\n=======================================================");
      console.log(" AGENTSHIELD ULTIMATE SUPPORTED AGENT INTEGRATIONS");
      console.log("=======================================================");
      const list = UniversalAgentAdapterRegistry.listAll();
      for (const item of list) {
        console.log(` • ${item.name.padEnd(20)}: ${item.support}`);
      }
      console.log("=======================================================\n");
      break;
    }

    case "dashboard": {
      const preferredPort = args[1] ? parseInt(args[1], 10) : 3840;
      console.log("\n[*] Initiating AgentShield Local Security Dashboard...");
      const report = shield.scanWorkspace();
      const inst = await DashboardServer.start(report, preferredPort, shield.auditLogger);
      console.log(`\n=======================================================`);
      console.log(` AGENTSHIELD ULTIMATE SECURE DASHBOARD ONLINE`);
      console.log(`=======================================================`);
      console.log(` Access URL   : ${inst.url}`);
      console.log(` Bound Port   : ${inst.port}`);
      console.log(` Expires At   : ${new Date(inst.expiresAt).toISOString()}`);
      console.log(` Security     : HttpOnly cookie, TTL expiry, CSRF & local-only host binding`);
      console.log(` Press Ctrl+C to terminate dashboard server.`);
      console.log(`=======================================================\n`);
      break;
    }

    default: {
      console.log(`
AgentShield Ultimate — Autonomous AI Agent Security Framework (CLI)
Usage: agentshield <command> [options]

Commands:
  init                        Initialize .agentshield/config.json safely
  scan [--json|--sarif|--md]  Run multi-vector static workspace security scan
  audit                       Audit workspace configuration and findings
  red-team                    Execute local adversarial red-team fixture suite
  threat-model                Display trust boundaries and enforcement scope
  fix                         Apply safe remediation actions with backup
  policy <strict|balanced|dev> Persist and configure active policy profile
  integrations                List agent SDK adapters and support levels
  dashboard [port]            Launch local authenticated security dashboard
  version                     Display installed AgentShield framework version
`);
    }
  }
}

runCli().catch((err) => {
  process.stderr.write(`[!] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
