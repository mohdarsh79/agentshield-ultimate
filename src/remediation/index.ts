import * as fs from "fs";
import * as path from "path";
import { SecurityFinding } from "../types";

export interface RemediationResult {
  remediatedCount: number;
  backupDir: string;
  actionsTaken: string[];
  remediatedFindings: SecurityFinding[];
}

export class RemediationEngine {
  private backupDir: string;
  private workspaceRoot: string;
  private trackedCreations: Set<string> = new Set();

  constructor(workspaceRoot: string = process.cwd()) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.backupDir = path.join(this.workspaceRoot, ".agentshield_backup", Date.now().toString());
  }

  public remediate(findings: SecurityFinding[], workspaceRoot: string = this.workspaceRoot): RemediationResult {
    const ws = path.resolve(workspaceRoot);
    const actionsTaken: string[] = [];
    const remediatedFindings: SecurityFinding[] = [];
    const remediatedCount = 0;

    if (!fs.existsSync(this.backupDir)) {
      fs.mkdirSync(this.backupDir, { recursive: true });
    }

    for (const finding of findings) {
      const isEnvFinding =
        (finding.category === "CREDENTIAL" || finding.category === "FILESYSTEM") &&
        path.basename(finding.affectedResource).startsWith(".env");

      if (isEnvFinding) {
        const gitignorePath = path.join(ws, ".gitignore");
        const existedBefore = fs.existsSync(gitignorePath);
        if (existedBefore && fs.lstatSync(gitignorePath).isSymbolicLink()) {
          finding.remediationStatus = "ACTION_REQUIRED";
          actionsTaken.push(`Refused to modify symlinked .gitignore; operator action required for ${finding.affectedResource}`);
          continue;
        }

        if (this.backupFile(gitignorePath, existedBefore)) {
          let gitignore = existedBefore ? fs.readFileSync(gitignorePath, "utf-8") : "";
          if (!gitignore.includes(".env")) {
            gitignore += "\n# Added by AgentShield Ultimate remediation\n.env\n.env.*\n";
            fs.writeFileSync(gitignorePath, gitignore, "utf-8");
            actionsTaken.push(
              `Appended .env ignore patterns to ${gitignorePath}; finding remains ACTION_REQUIRED until file is secured/removed and secrets rotated`
            );
          }
          // ASH-011: Adding .env to .gitignore is preventive only; it does NOT remove the file,
          // scrub git history, or rotate credentials, so the finding MUST remain ACTION_REQUIRED.
          finding.remediationStatus = "ACTION_REQUIRED";
        }
      }

      if (finding.category === "MCP" && finding.title.includes("Hardcoded Secret")) {
        finding.remediationStatus = "ACTION_REQUIRED";
        actionsTaken.push(`Marked ${finding.affectedResource} for operator action: externalize secret into environment variables.`);
      }
    }

    return {
      remediatedCount,
      backupDir: this.backupDir,
      actionsTaken,
      remediatedFindings
    };
  }

  public rollback(): boolean {
    if (!fs.existsSync(this.backupDir)) return false;

    for (const createdRel of this.trackedCreations) {
      const createdPath = path.resolve(this.workspaceRoot, createdRel);
      const rel = path.relative(this.workspaceRoot, createdPath);
      if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
      if (fs.existsSync(createdPath)) {
        try {
          if (!fs.lstatSync(createdPath).isSymbolicLink()) {
            fs.unlinkSync(createdPath);
          }
        } catch {
          // Ignore delete errors
        }
      }
    }

    const files = fs.readdirSync(this.backupDir);
    for (const f of files) {
      const src = path.join(this.backupDir, f);
      const dest = path.resolve(this.workspaceRoot, f);
      const rel = path.relative(this.workspaceRoot, dest);
      if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
      fs.copyFileSync(src, dest);
    }
    return true;
  }

  private backupFile(targetPath: string, existed: boolean): boolean {
    try {
      if (existed && fs.existsSync(targetPath)) {
        if (fs.lstatSync(targetPath).isSymbolicLink()) return false;
        const dest = path.join(this.backupDir, path.basename(targetPath));
        fs.copyFileSync(targetPath, dest);
      } else {
        this.trackedCreations.add(path.relative(this.workspaceRoot, targetPath));
      }
      return true;
    } catch {
      return false;
    }
  }
}
