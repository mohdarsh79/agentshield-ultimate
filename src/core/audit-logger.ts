import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { AgentActionContext, SecurityEvaluationResult } from "../types";
import { SecretGuard } from "../secret-guard";

export type AuditMacMode = "HMAC_SHA256" | "UNKEYED_SHA256";

export interface AuditRecord {
  id: string;
  timestamp: string;
  actor: string;
  actionType: string;
  target: string;
  allowed: boolean;
  blockedReason?: string;
  findingsCount: number;
  prevHash: string;
  hash: string;
  macMode?: AuditMacMode;
  authMac?: string;
}

export interface HashChainVerificationResult {
  isValid: boolean;
  authenticated: boolean;
  macMode: AuditMacMode;
  totalRecords: number;
  corruptRecordIndex?: number;
  corruptRecordId?: string;
  reason?: string;
}

export interface AuditLoggerOptions {
  logPath?: string;
  hmacKey?: string | Buffer;
  maxFileSizeBytes?: number;
  maxRotatedFiles?: number;
  failClosed?: boolean;
  remoteSink?: (record: AuditRecord) => void;
}

const GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";
const MIN_AUDIT_HMAC_KEY_BYTES = 32;

function timingSafeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class AuditLogger {
  private logPath: string;
  private lastHash: string = GENESIS_HASH;
  private hmacKey?: Buffer;
  private maxFileSizeBytes: number;
  private maxRotatedFiles: number;
  private failClosed: boolean;
  private remoteSink?: (record: AuditRecord) => void;

  constructor(customPathOrOptions?: string | AuditLoggerOptions) {
    const opts: AuditLoggerOptions =
      typeof customPathOrOptions === "string"
        ? { logPath: customPathOrOptions }
        : (customPathOrOptions || {});

    this.logPath = path.resolve(opts.logPath || path.resolve(process.cwd(), "audit.jsonl"));
    this.maxFileSizeBytes = opts.maxFileSizeBytes ?? 10 * 1024 * 1024;
    this.maxRotatedFiles = opts.maxRotatedFiles ?? 5;
    this.failClosed = opts.failClosed ?? false;
    this.remoteSink = opts.remoteSink;

    const rawKey = opts.hmacKey ?? process.env.AGENTSHIELD_AUDIT_KEY;
    if (rawKey) {
      const keyBuf = Buffer.isBuffer(rawKey) ? rawKey : Buffer.from(rawKey, "utf-8");
      if (keyBuf.length < MIN_AUDIT_HMAC_KEY_BYTES) {
        throw new Error(`AuditLogger HMAC key must be at least ${MIN_AUDIT_HMAC_KEY_BYTES} bytes`);
      }
      this.hmacKey = keyBuf;
    }

    this.assertSafeLogPath();
    this.initLastHash();
  }

  public isAuthenticatedMode(): boolean {
    return Boolean(this.hmacKey);
  }

  private assertSafeLogPath(): void {
    const dir = path.dirname(this.logPath);
    if (fs.existsSync(dir)) {
      const dirStat = fs.lstatSync(dir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new Error(`Unsafe audit log directory (symlink or non-directory): ${dir}`);
      }
    }
    if (fs.existsSync(this.logPath)) {
      const fileStat = fs.lstatSync(this.logPath);
      if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
        throw new Error(`Unsafe audit log file (symlink or non-regular file): ${this.logPath}`);
      }
    }
  }

  private initLastHash(): void {
    if (fs.existsSync(this.logPath)) {
      try {
        const content = fs.readFileSync(this.logPath, "utf-8").trim();
        const lines = content.split("\n").filter(Boolean);
        if (lines.length > 0) {
          const lastRecord = JSON.parse(lines[lines.length - 1]);
          if (lastRecord.hash) {
            this.lastHash = lastRecord.hash;
          }
        }
      } catch {
        // Fallback to genesis hash if unreadable
      }
    }
  }

  public computeRecordHash(
    id: string,
    timestamp: string,
    actor: string,
    actionType: string,
    target: string,
    allowed: boolean,
    blockedReason: string | undefined,
    findingsCount: number,
    prevHash: string
  ): string {
    const rawData = `${id}|${timestamp}|${actor}|${actionType}|${target}|${allowed}|${blockedReason || ""}|${findingsCount}|${prevHash}`;
    return crypto.createHash("sha256").update(rawData).digest("hex");
  }

  private computeRecordHmac(recordHash: string, prevHash: string): string {
    if (!this.hmacKey) {
      throw new Error("HMAC key unavailable");
    }
    return crypto.createHmac("sha256", this.hmacKey).update(`${prevHash}|${recordHash}`).digest("hex");
  }

  private redactField(value: string | undefined): string | undefined {
    if (value === undefined) return undefined;
    return SecretGuard.scanAndRedact(value, "audit_log").redactedText;
  }

  public logAction(ctx: AgentActionContext, result: SecurityEvaluationResult): AuditRecord {
    const recordId = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    const findingsCount = result.findings ? result.findings.length : 0;

    // ASH-008: Redact secrets in actor, target, and blockedReason before hashing or persisting
    const safeActor = this.redactField(String(ctx.actor || "unknown")) || "unknown";
    const safeTarget = this.redactField(String(ctx.target || "")) || "";
    const safeReason = this.redactField(result.blockedReason);

    const macMode: AuditMacMode = this.hmacKey ? "HMAC_SHA256" : "UNKEYED_SHA256";

    try {
      this.assertSafeLogPath();
      const dir = path.dirname(this.logPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      }

      // Log rotation check with bounded retention
      if (fs.existsSync(this.logPath)) {
        const stat = fs.statSync(this.logPath);
        if (stat.size > this.maxFileSizeBytes) {
          const rotated = `${this.logPath}.${Date.now()}.bak`;
          fs.renameSync(this.logPath, rotated);
          this.lastHash = GENESIS_HASH;
          this.enforceRetention();
        }
      }

      const prevHash = this.lastHash;
      const hash = this.computeRecordHash(
        recordId,
        timestamp,
        safeActor,
        ctx.actionType,
        safeTarget,
        result.allowed,
        safeReason,
        findingsCount,
        prevHash
      );

      const record: AuditRecord = {
        id: recordId,
        timestamp,
        actor: safeActor,
        actionType: ctx.actionType,
        target: safeTarget,
        allowed: result.allowed,
        blockedReason: safeReason,
        findingsCount,
        prevHash,
        hash,
        macMode,
        ...(this.hmacKey ? { authMac: this.computeRecordHmac(hash, prevHash) } : {})
      };

      fs.appendFileSync(this.logPath, JSON.stringify(record) + "\n", { encoding: "utf-8", mode: 0o600 });
      this.lastHash = hash;

      if (this.remoteSink) {
        this.remoteSink({ ...record });
      }
      return record;
    } catch (err: unknown) {
      if (this.failClosed) {
        throw new Error(`AuditLogger fail-closed error: ${err instanceof Error ? err.message : String(err)}`);
      }
      const fallbackHash = this.computeRecordHash(
        recordId, timestamp, safeActor, ctx.actionType, safeTarget, result.allowed, safeReason, findingsCount, this.lastHash
      );
      return {
        id: recordId,
        timestamp,
        actor: safeActor,
        actionType: ctx.actionType,
        target: safeTarget,
        allowed: result.allowed,
        blockedReason: safeReason,
        findingsCount,
        prevHash: this.lastHash,
        hash: fallbackHash,
        macMode
      };
    }
  }

  private enforceRetention(): void {
    try {
      const dir = path.dirname(this.logPath);
      const base = path.basename(this.logPath);
      const backups = fs
        .readdirSync(dir)
        .filter((f) => f.startsWith(`${base}.`) && f.endsWith(".bak"))
        .sort();
      while (backups.length > this.maxRotatedFiles) {
        const oldest = backups.shift();
        if (oldest) {
          fs.unlinkSync(path.join(dir, oldest));
        }
      }
    } catch {
      // Best-effort retention cleanup
    }
  }

  public getRecords(): AuditRecord[] {
    this.assertSafeLogPath();
    if (!fs.existsSync(this.logPath)) return [];
    const content = fs.readFileSync(this.logPath, "utf-8").trim();
    if (!content) return [];
    return content.split("\n").filter(Boolean).map((line) => JSON.parse(line));
  }

  public verifyLogIntegrity(): HashChainVerificationResult {
    const macMode: AuditMacMode = this.hmacKey ? "HMAC_SHA256" : "UNKEYED_SHA256";
    const records = this.getRecords();
    if (records.length === 0) {
      return { isValid: true, authenticated: Boolean(this.hmacKey), macMode, totalRecords: 0 };
    }

    let expectedPrevHash = GENESIS_HASH;
    let allAuthenticated = Boolean(this.hmacKey);

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];

      if (rec.prevHash !== expectedPrevHash) {
        return {
          isValid: false,
          authenticated: false,
          macMode,
          totalRecords: records.length,
          corruptRecordIndex: i,
          corruptRecordId: rec.id,
          reason: `Broken hash chain at index ${i}: prevHash mismatch.`
        };
      }

      const recomputed = this.computeRecordHash(
        rec.id,
        rec.timestamp,
        rec.actor,
        rec.actionType,
        rec.target,
        rec.allowed,
        rec.blockedReason,
        rec.findingsCount,
        rec.prevHash
      );

      if (!timingSafeEquals(recomputed, rec.hash)) {
        return {
          isValid: false,
          authenticated: false,
          macMode,
          totalRecords: records.length,
          corruptRecordIndex: i,
          corruptRecordId: rec.id,
          reason: `Cryptographic digest mismatch at index ${i}. Record content was tampered with.`
        };
      }

      if (this.hmacKey) {
        if (!rec.authMac || typeof rec.authMac !== "string") {
          return {
            isValid: false,
            authenticated: false,
            macMode,
            totalRecords: records.length,
            corruptRecordIndex: i,
            corruptRecordId: rec.id,
            reason: `Missing HMAC authentication tag at index ${i}.`
          };
        }
        const expectedMac = this.computeRecordHmac(rec.hash, rec.prevHash);
        if (!timingSafeEquals(expectedMac, rec.authMac)) {
          return {
            isValid: false,
            authenticated: false,
            macMode,
            totalRecords: records.length,
            corruptRecordIndex: i,
            corruptRecordId: rec.id,
            reason: `HMAC verification failed at index ${i}: log forged or key mismatch.`
          };
        }
      } else {
        allAuthenticated = false;
      }

      expectedPrevHash = rec.hash;
    }

    return {
      isValid: true,
      authenticated: allAuthenticated,
      macMode,
      totalRecords: records.length
    };
  }
}
