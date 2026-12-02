import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import {
  AgentActionContext,
  ApprovalAuthenticator,
  ApprovalAuthenticationResult
} from "../types";

export interface ApprovalRequest {
  id: string;
  token: string;
  actor: string;
  actionType: string;
  target: string;
  parametersHash: string;
  contextDigest: string;
  createdAt: number;
  expiresAt: number;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "CONSUMED" | "CANCELLED";
  reason: string;
  resolvedBy?: string;
  resolvedMethod?: string;
  resolvedAt?: number;
  consumedAt?: number;
}

export interface ApprovalEngineOptions {
  defaultTtlSeconds?: number;
  maxRequests?: number;
  authenticator?: ApprovalAuthenticator;
  persistencePath?: string;
  hmacKey?: string | Buffer;
}

interface PersistedApprovalSnapshot {
  version: number;
  antiReplayCounter: number;
  consumedDigests: string[];
  requests: ApprovalRequest[];
  hmac: string;
}

const MIN_HMAC_KEY_BYTES = 32;

/**
 * Recursively canonicalizes arbitrary JSON values by sorting object keys at every depth.
 */
export function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    const prop = obj[key];
    if (prop !== undefined) {
      sorted[key] = canonicalizeValue(prop);
    }
  }
  return sorted;
}

export function canonicalStringify(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function timingSafeHexEquals(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class ApprovalEngine {
  private requests: Map<string, ApprovalRequest> = new Map();
  private consumedTokens: Set<string> = new Set();
  private defaultTtlMs: number;
  private maxRequests: number;
  private authenticator?: ApprovalAuthenticator;
  private persistenceFilePath?: string;
  private hmacKey?: Buffer;
  private antiReplayCounter: number = 0;
  private persistenceIntegrityFailed: boolean = false;
  private activeLock: boolean = false;

  /**
   * Supports both positional parameters (backward-compatible) and an explicit options object.
   * Persistence is NEVER enabled automatically inside workspace-writable directories.
   */
  constructor(
    defaultTtlSecondsOrOptions: number | ApprovalEngineOptions = 300,
    maxRequests: number = 1000,
    authenticatorOrUnused?: ApprovalAuthenticator | string,
    persistenceOptions?: { filePath: string; hmacKey: string | Buffer }
  ) {
    let opts: ApprovalEngineOptions;
    if (typeof defaultTtlSecondsOrOptions === "object" && defaultTtlSecondsOrOptions !== null) {
      opts = defaultTtlSecondsOrOptions;
    } else {
      opts = {
        defaultTtlSeconds: defaultTtlSecondsOrOptions,
        maxRequests,
        authenticator: typeof authenticatorOrUnused === "function" ? authenticatorOrUnused : undefined,
        persistencePath: persistenceOptions?.filePath,
        hmacKey: persistenceOptions?.hmacKey
      };
    }

    const ttl = opts.defaultTtlSeconds ?? 300;
    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new Error("ApprovalEngine requires a positive defaultTtlSeconds");
    }
    this.defaultTtlMs = ttl * 1000;
    this.maxRequests = Math.max(1, opts.maxRequests ?? 1000);
    this.authenticator = opts.authenticator;

    if (opts.persistencePath) {
      if (!opts.hmacKey) {
        throw new Error("ApprovalEngine persistence requires an out-of-band HMAC key (>= 32 bytes)");
      }
      const keyBuf = Buffer.isBuffer(opts.hmacKey) ? opts.hmacKey : Buffer.from(opts.hmacKey, "utf-8");
      if (keyBuf.length < MIN_HMAC_KEY_BYTES) {
        throw new Error(`ApprovalEngine HMAC key must be at least ${MIN_HMAC_KEY_BYTES} bytes`);
      }
      this.hmacKey = keyBuf;
      this.persistenceFilePath = path.resolve(opts.persistencePath);
      this.loadFromDisk();
    }
  }

  public hasAuthenticator(): boolean {
    return typeof this.authenticator === "function";
  }

  public isPersistenceHealthy(): boolean {
    return !this.persistenceIntegrityFailed;
  }

  public createRequest(ctx: AgentActionContext, reason: string): ApprovalRequest {
    if (!ctx.actor || !ctx.actionType || !ctx.target) {
      throw new Error("Approval request requires non-empty actor, actionType, and target");
    }
    this.cleanupExpired();

    if (this.requests.size >= this.maxRequests) {
      const oldestKey = this.requests.keys().next().value;
      if (oldestKey) this.requests.delete(oldestKey);
    }

    const id = crypto.randomUUID();
    const token = crypto.randomBytes(32).toString("hex");
    const parametersHash = this.computeParamsHash(ctx);
    const contextDigest = this.computeContextDigest(ctx, reason);
    const now = Date.now();

    const request: ApprovalRequest = {
      id,
      token,
      actor: ctx.actor,
      actionType: ctx.actionType,
      target: ctx.target,
      parametersHash,
      contextDigest,
      createdAt: now,
      expiresAt: now + this.defaultTtlMs,
      status: "PENDING",
      reason
    };

    this.requests.set(token, request);
    this.antiReplayCounter++;
    this.saveToDisk();
    return { ...request };
  }

  /**
   * Synchronously resolves a pending approval request using the configured synchronous ApprovalAuthenticator.
   * Fails closed if no authenticator is configured, if the authenticator returns a Promise, throws, or denies.
   */
  public resolveRequest(
    token: string,
    approved: boolean,
    claimedApprover?: string,
    credential?: unknown
  ): boolean {
    if (this.persistenceIntegrityFailed) return false;
    const req = this.requests.get(token);
    if (!req) return false;

    if (Date.now() > req.expiresAt) {
      if (req.status === "PENDING" || req.status === "APPROVED") {
        req.status = "EXPIRED";
        this.saveToDisk();
      }
      return false;
    }

    // Only PENDING requests can be resolved (prevents re-approving CONSUMED/REJECTED/CANCELLED requests)
    if (req.status !== "PENDING") {
      return false;
    }

    if (!this.authenticator) {
      return false;
    }

    let authResult: ApprovalAuthenticationResult | Promise<ApprovalAuthenticationResult>;
    try {
      authResult = this.authenticator({
        requestId: req.id,
        actor: req.actor,
        actionType: req.actionType,
        target: req.target,
        parametersHash: req.parametersHash,
        reason: req.reason,
        approved,
        claimedApprover,
        credential
      });
    } catch {
      return false;
    }

    // Synchronous resolution cannot await async authenticators: fail closed
    if (authResult instanceof Promise || typeof (authResult as any)?.then === "function") {
      return false;
    }

    return this.applyResolution(req, approved, authResult as ApprovalAuthenticationResult);
  }

  /**
   * Asynchronously resolves a pending approval request supporting async ApprovalAuthenticators (e.g. external IdP).
   */
  public async resolveRequestAsync(
    token: string,
    approved: boolean,
    claimedApprover?: string,
    credential?: unknown,
    overrideAuthenticator?: ApprovalAuthenticator
  ): Promise<boolean> {
    if (this.persistenceIntegrityFailed) return false;
    const req = this.requests.get(token);
    if (!req) return false;

    if (Date.now() > req.expiresAt) {
      if (req.status === "PENDING" || req.status === "APPROVED") {
        req.status = "EXPIRED";
        this.saveToDisk();
      }
      return false;
    }

    if (req.status !== "PENDING") {
      return false;
    }

    const auth = overrideAuthenticator || this.authenticator;
    if (!auth) {
      return false;
    }

    let authResult: ApprovalAuthenticationResult;
    try {
      authResult = await auth({
        requestId: req.id,
        actor: req.actor,
        actionType: req.actionType,
        target: req.target,
        parametersHash: req.parametersHash,
        reason: req.reason,
        approved,
        claimedApprover,
        credential
      });
    } catch {
      return false;
    }

    return this.applyResolution(req, approved, authResult);
  }

  private applyResolution(
    req: ApprovalRequest,
    approved: boolean,
    authResult: ApprovalAuthenticationResult
  ): boolean {
    if (!authResult || authResult.authenticated !== true || !authResult.approverId || !authResult.approverId.trim()) {
      return false;
    }

    if (req.status !== "PENDING") {
      return false;
    }

    req.status = approved ? "APPROVED" : "REJECTED";
    req.resolvedBy = authResult.approverId.trim();
    req.resolvedMethod = authResult.method || "authenticated-callback";
    req.resolvedAt = Date.now();
    this.antiReplayCounter++;
    this.saveToDisk();
    return true;
  }

  public cancelRequest(tokenOrId: string): boolean {
    const req = this.findRequestInternal(tokenOrId);
    if (!req) return false;
    if (req.status !== "PENDING" && req.status !== "APPROVED") {
      return false;
    }
    req.status = "CANCELLED";
    this.antiReplayCounter++;
    this.saveToDisk();
    return true;
  }

  /**
   * One-time verification and atomic consumption bound to actor, actionType, target, recursive parameters, and reason.
   */
  public verifyApproval(
    token: string,
    ctx: AgentActionContext,
    expectedReason?: string
  ): { valid: boolean; reason?: string } {
    if (this.persistenceIntegrityFailed) {
      return { valid: false, reason: "Approval persistence integrity verification failed (fail-closed)" };
    }
    if (!token || typeof token !== "string") {
      return { valid: false, reason: "Approval token not found or invalid" };
    }
    if (this.activeLock) {
      return { valid: false, reason: "Concurrent approval consumption rejected" };
    }

    this.activeLock = true;
    let fileLockFd: number | undefined;
    const lockPath = this.persistenceFilePath ? `${this.persistenceFilePath}.lock` : undefined;
    try {
      // Multi-process exclusive lock + refresh when persistence is enabled
      if (lockPath && this.persistenceFilePath) {
        const dir = path.dirname(this.persistenceFilePath);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        try {
          fileLockFd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
        } catch {
          return { valid: false, reason: "Approval persistence lock busy (concurrent consumption prevented)" };
        }
        if (fs.existsSync(this.persistenceFilePath)) {
          // Sync consumedDigests from disk (without downgrading active in-process APPROVED requests)
          try {
            this.assertSafePersistencePath(this.persistenceFilePath);
            const diskParsed = JSON.parse(fs.readFileSync(this.persistenceFilePath, "utf-8")) as PersistedApprovalSnapshot;
            const diskBody: Omit<PersistedApprovalSnapshot, "hmac"> = {
              version: diskParsed.version,
              antiReplayCounter: diskParsed.antiReplayCounter,
              consumedDigests: diskParsed.consumedDigests,
              requests: diskParsed.requests
            };
            if (!timingSafeHexEquals(this.computeSnapshotHmac(diskBody), diskParsed.hmac)) {
              this.persistenceIntegrityFailed = true;
              return { valid: false, reason: "Approval persistence integrity verification failed (fail-closed)" };
            }
            for (const d of diskParsed.consumedDigests) {
              this.consumedTokens.add(d);
            }
          } catch {
            this.persistenceIntegrityFailed = true;
            return { valid: false, reason: "Approval persistence integrity verification failed (fail-closed)" };
          }
        }
      }

      const tokenHash = this.hashToken(token);
      if (this.consumedTokens.has(tokenHash)) {
        return { valid: false, reason: "Approval token has already been consumed (replay attempt blocked)" };
      }

      const req = this.requests.get(token);
      if (!req || !timingSafeHexEquals(req.token, token)) {
        return { valid: false, reason: "Approval token not found or invalid" };
      }

      if (req.status === "CONSUMED") {
        return { valid: false, reason: "Approval token has already been consumed (replay attempt blocked)" };
      }

      if (Date.now() > req.expiresAt) {
        req.status = "EXPIRED";
        this.saveToDisk();
        return { valid: false, reason: "Approval token has expired (TTL exceeded)" };
      }

      if (req.status !== "APPROVED") {
        return { valid: false, reason: `Approval status is ${req.status}` };
      }

      if (!req.resolvedBy) {
        return { valid: false, reason: "Approval missing authenticated approver identity" };
      }

      if (ctx.actor !== req.actor) {
        return { valid: false, reason: "Cryptographic actor mismatch: Approval bound to different actor" };
      }

      if (expectedReason !== undefined && expectedReason !== req.reason) {
        return { valid: false, reason: "Approval reason mismatch: Transaction context changed" };
      }

      const currentParamsHash = this.computeParamsHash(ctx);
      if (!timingSafeHexEquals(currentParamsHash, req.parametersHash)) {
        return {
          valid: false,
          reason: "Cryptographic parameter mismatch: Action parameters modified after approval"
        };
      }

      const currentContextDigest = this.computeContextDigest(ctx, req.reason);
      if (!timingSafeHexEquals(currentContextDigest, req.contextDigest)) {
        return {
          valid: false,
          reason: "Cryptographic context mismatch: Action envelope modified after approval"
        };
      }

      // Atomic consumption before persistence
      req.status = "CONSUMED";
      req.consumedAt = Date.now();
      this.consumedTokens.add(tokenHash);
      this.antiReplayCounter++;
      this.saveToDisk();

      return { valid: true };
    } finally {
      if (fileLockFd !== undefined) {
        try { fs.closeSync(fileLockFd); } catch {}
        if (lockPath) {
          try { fs.unlinkSync(lockPath); } catch {}
        }
      }
      this.activeLock = false;
    }
  }

  public getPendingRequests(): ApprovalRequest[] {
    this.cleanupExpired();
    return Array.from(this.requests.values())
      .filter((r) => r.status === "PENDING")
      .map((r) => ({ ...r }));
  }

  public getRequest(tokenOrId: string): ApprovalRequest | undefined {
    const req = this.findRequestInternal(tokenOrId);
    return req ? { ...req } : undefined;
  }

  private findRequestInternal(tokenOrId: string): ApprovalRequest | undefined {
    for (const req of this.requests.values()) {
      if (timingSafeHexEquals(req.token, tokenOrId) || req.id === tokenOrId) {
        return req;
      }
    }
    return undefined;
  }

  public cleanupExpired(): number {
    const now = Date.now();
    let expiredCount = 0;
    for (const req of this.requests.values()) {
      if (now > req.expiresAt && (req.status === "PENDING" || req.status === "APPROVED")) {
        req.status = "EXPIRED";
        expiredCount++;
      }
    }
    if (expiredCount > 0) this.saveToDisk();
    return expiredCount;
  }

  private computeParamsHash(ctx: AgentActionContext): string {
    const canonicalParams = canonicalStringify(ctx.parameters || {});
    return crypto
      .createHash("sha256")
      .update(`${ctx.actor}|${ctx.actionType}|${ctx.target}|${canonicalParams}`)
      .digest("hex");
  }

  private computeContextDigest(ctx: AgentActionContext, reason: string): string {
    const canonicalParams = canonicalStringify(ctx.parameters || {});
    return crypto
      .createHash("sha256")
      .update(
        canonicalStringify({
          actor: ctx.actor,
          actionType: ctx.actionType,
          target: ctx.target,
          parameters: canonicalParams,
          reason
        })
      )
      .digest("hex");
  }

  private hashToken(token: string): string {
    return crypto.createHash("sha256").update(token).digest("hex");
  }

  private computeSnapshotHmac(payload: Omit<PersistedApprovalSnapshot, "hmac">): string {
    if (!this.hmacKey) {
      throw new Error("HMAC key unavailable for approval persistence");
    }
    return crypto
      .createHmac("sha256", this.hmacKey)
      .update(canonicalStringify(payload))
      .digest("hex");
  }

  private assertSafePersistencePath(filePath: string): void {
    const dir = path.dirname(filePath);
    if (fs.existsSync(dir)) {
      const dirStat = fs.lstatSync(dir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new Error("Refusing approval persistence inside symlinked or non-directory path");
      }
    }
    if (fs.existsSync(filePath)) {
      const fileStat = fs.lstatSync(filePath);
      if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
        throw new Error("Refusing approval persistence to symlinked or non-regular file");
      }
    }
  }

  private saveToDisk(): void {
    if (!this.persistenceFilePath || !this.hmacKey) return;
    this.assertSafePersistencePath(this.persistenceFilePath);

    const dir = path.dirname(this.persistenceFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    const body: Omit<PersistedApprovalSnapshot, "hmac"> = {
      version: 1,
      antiReplayCounter: this.antiReplayCounter,
      consumedDigests: Array.from(this.consumedTokens),
      requests: Array.from(this.requests.values())
    };
    const hmac = this.computeSnapshotHmac(body);
    const snapshot: PersistedApprovalSnapshot = { ...body, hmac };

    const tmpPath = `${this.persistenceFilePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(snapshot, null, 2), { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmpPath, this.persistenceFilePath);
  }

  private loadFromDisk(): void {
    if (!this.persistenceFilePath || !this.hmacKey) return;
    if (!fs.existsSync(this.persistenceFilePath)) return;

    try {
      this.assertSafePersistencePath(this.persistenceFilePath);
      const raw = fs.readFileSync(this.persistenceFilePath, "utf-8");
      const parsed = JSON.parse(raw) as PersistedApprovalSnapshot;

      if (
        !parsed ||
        parsed.version !== 1 ||
        !Array.isArray(parsed.requests) ||
        !Array.isArray(parsed.consumedDigests) ||
        typeof parsed.hmac !== "string"
      ) {
        this.persistenceIntegrityFailed = true;
        return;
      }

      const body: Omit<PersistedApprovalSnapshot, "hmac"> = {
        version: parsed.version,
        antiReplayCounter: parsed.antiReplayCounter,
        consumedDigests: parsed.consumedDigests,
        requests: parsed.requests
      };
      const expectedHmac = this.computeSnapshotHmac(body);
      if (!timingSafeHexEquals(expectedHmac, parsed.hmac)) {
        this.persistenceIntegrityFailed = true;
        return;
      }

      this.antiReplayCounter = typeof parsed.antiReplayCounter === "number" ? parsed.antiReplayCounter : 0;
      for (const digest of parsed.consumedDigests) {
        this.consumedTokens.add(digest);
      }

      for (const item of parsed.requests) {
        // Security invariant (ASH-004): Any previously APPROVED unconsumed request must be downgraded to PENDING on restart
        const restoredStatus = item.status === "APPROVED" ? "PENDING" : item.status;
        if (restoredStatus === "CONSUMED") {
          this.consumedTokens.add(this.hashToken(item.token));
        }
        this.requests.set(item.token, {
          ...item,
          status: restoredStatus
        });
      }
    } catch {
      this.persistenceIntegrityFailed = true;
    }
  }
}
