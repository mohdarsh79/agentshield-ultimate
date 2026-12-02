import * as http from "http";
import * as crypto from "crypto";
import { SecurityScoreReport } from "../types";
import { AuditLogger } from "../core/audit-logger";

export interface DashboardOptions {
  sessionTtlMs?: number;
}

export interface DashboardInstance {
  server: http.Server;
  port: number;
  authToken: string;
  csrfToken: string;
  expiresAt: number;
  url: string;
  revokeSession: () => void;
  stop: () => Promise<void>;
}

const DEFAULT_SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
const ALLOWED_LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

function escapeHtml(unsafe: string): string {
  return String(unsafe)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// ASH-015: Safely parse malformed percent-encoded cookies without throwing
function parseCookies(cookieHeader?: string): Record<string, string> {
  const list: Record<string, string> = {};
  if (!cookieHeader) return list;
  for (const cookie of cookieHeader.split(";")) {
    const eqIdx = cookie.indexOf("=");
    if (eqIdx === -1) continue;
    const key = cookie.slice(0, eqIdx).trim();
    const rawVal = cookie.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      list[key] = decodeURIComponent(rawVal);
    } catch {
      // Ignore malformed percent-encoding safely
    }
  }
  return list;
}

function timingSafeTokenEquals(a: string | undefined, b: string): boolean {
  if (!a || typeof a !== "string") return false;
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class DashboardServer {
  public static start(
    report: SecurityScoreReport,
    preferredPort: number = 3840,
    auditLogger?: AuditLogger,
    options: DashboardOptions = {}
  ): Promise<DashboardInstance> {
    return new Promise((resolve, reject) => {
      const authToken = crypto.randomBytes(32).toString("hex");
      const csrfToken = crypto.randomBytes(24).toString("hex");
      const sessionTtlMs = options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
      const expiresAt = Date.now() + sessionTtlMs;
      let revoked = false;
      const logger = auditLogger || new AuditLogger();

      const server = http.createServer((req, res) => {
        res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
        res.setHeader("Pragma", "no-cache");
        res.setHeader("Expires", "0");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline' 'self';");

        const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
        if (fetchSite === "cross-site") {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: Cross-site request blocked" }));
          return;
        }

        const rawHost = req.headers.host || "";
        const hostname = rawHost.startsWith("[")
          ? rawHost.slice(0, rawHost.indexOf("]") + 1).toLowerCase()
          : rawHost.split(":")[0].toLowerCase();

        if (!ALLOWED_LOCAL_HOSTS.has(hostname)) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: Invalid Host header" }));
          return;
        }

        let reqUrl: URL;
        try {
          reqUrl = new URL(req.url || "/", `http://${req.headers.host}`);
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Bad Request: Invalid URL" }));
          return;
        }

        // ASH-016: Enforce session TTL & revocation
        if (revoked || Date.now() > expiresAt) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Unauthorized: Session expired or revoked" }));
          return;
        }

        const cookies = parseCookies(req.headers.cookie);
        const queryToken = reqUrl.searchParams.get("token") || undefined;
        const sessionToken = cookies["agentshield_session"];
        const bearerToken = req.headers["authorization"]?.replace(/^Bearer\s+/i, "");

        const isAuthenticated =
          timingSafeTokenEquals(sessionToken, authToken) ||
          timingSafeTokenEquals(bearerToken, authToken) ||
          timingSafeTokenEquals(queryToken, authToken);

        if (!isAuthenticated) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Unauthorized: Valid session cookie or Authorization header required" }));
          return;
        }

        // CSRF validation for mutating endpoints
        if (req.method !== "GET" && req.method !== "HEAD") {
          const origin = req.headers.origin;
          if (origin) {
            try {
              const parsedOrigin = new URL(origin);
              if (!ALLOWED_LOCAL_HOSTS.has(parsedOrigin.hostname.toLowerCase())) {
                res.writeHead(403, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ error: "Forbidden: Cross-origin request rejected" }));
                return;
              }
            } catch {
              res.writeHead(403, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "Forbidden: Invalid Origin" }));
              return;
            }
          }
          const headerCsrf = String(req.headers["x-csrf-token"] || "");
          if (!timingSafeTokenEquals(headerCsrf, csrfToken)) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Forbidden: Invalid or missing X-CSRF-Token" }));
            return;
          }
        }

        if (!sessionToken && isAuthenticated) {
          const maxAgeSec = Math.max(1, Math.floor((expiresAt - Date.now()) / 1000));
          res.setHeader(
            "Set-Cookie",
            `agentshield_session=${authToken}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}`
          );
        }

        if (reqUrl.pathname === "/api/logout" && req.method === "POST") {
          revoked = true;
          res.setHeader("Set-Cookie", "agentshield_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ revoked: true }));
          return;
        }

        if (reqUrl.pathname === "/api/report") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(report));
          return;
        }

        if (reqUrl.pathname === "/api/audit") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(logger.getRecords()));
          return;
        }

        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>AgentShield Ultimate Security Dashboard</title>
  <script>
    if (window.location.search && window.location.search.includes('token=')) {
      window.history.replaceState({}, document.title, window.location.pathname);
    }
  </script>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }
    .card { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 20px; border: 1px solid #334155; }
    .score { font-size: 48px; font-weight: bold; color: ${report.score >= 80 ? "#22c55e" : report.score >= 60 ? "#eab308" : "#ef4444"}; }
    .grade { font-size: 28px; margin-left: 12px; color: #94a3b8; }
    .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }
    .CRITICAL { background: #7f1d1d; color: #fca5a5; }
    .HIGH { background: #831843; color: #fbcfe8; }
    .MEDIUM { background: #713f12; color: #fef08a; }
    .LOW { background: #14532d; color: #bbf7d0; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; font-size: 13px; }
  </style>
</head>
<body>
  <h1>AgentShield Ultimate Security Dashboard</h1>
  <div class="card">
    <div style="display:flex; align-items:baseline;">
      <div class="score">${escapeHtml(String(report.score))} / 100</div>
      <div class="grade">Grade: ${escapeHtml(report.grade)}</div>
    </div>
    <p style="color:#94a3b8;">Total Tracked Findings: ${escapeHtml(String(report.totalFindings))} | Last Scan: ${escapeHtml(report.timestamp)}</p>
  </div>
  <div class="card">
    <h2>Security Findings</h2>
    <table>
      <thead>
        <tr><th>Severity</th><th>Category</th><th>Title</th><th>Resource</th></tr>
      </thead>
      <tbody>
        ${report.findings.map((f) => `<tr>
          <td><span class="badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td>${escapeHtml(f.category)}</td>
          <td><strong>${escapeHtml(f.title)}</strong><br><small style="color:#94a3b8">${escapeHtml(f.evidence)}</small></td>
          <td><code>${escapeHtml(f.affectedResource)}</code></td>
        </tr>`).join("")}
      </tbody>
    </table>
  </div>
</body>
</html>`);
      });

      server.once("error", (err) => {
        reject(err);
      });

      server.listen(preferredPort, "127.0.0.1", () => {
        const address = server.address();
        const actualPort = typeof address === "object" && address ? address.port : preferredPort;
        const url = `http://127.0.0.1:${actualPort}/?token=${authToken}`;

        resolve({
          server,
          port: actualPort,
          authToken,
          csrfToken,
          expiresAt,
          url,
          revokeSession: () => {
            revoked = true;
          },
          stop: () =>
            new Promise<void>((resStop) => {
              let stopped = false;
              const done = () => {
                if (!stopped) {
                  stopped = true;
                  resStop();
                }
              };
              try {
                if (typeof (server as any).closeAllConnections === "function") {
                  (server as any).closeAllConnections();
                }
                if (typeof (server as any).closeIdleConnections === "function") {
                  (server as any).closeIdleConnections();
                }
              } catch {
                // Ignore unsupported Node connection cleanup methods
              }
              server.close(() => done());
              setTimeout(done, 500).unref();
            })
        });
      });
    });
  }
}
