import * as dns from "dns";
import * as http from "http";
import * as https from "https";
import * as net from "net";
import * as tls from "tls";
import { SecurityFinding, AgentActionContext, SecurityEvaluationResult } from "../types";

export type DnsResolverFn = (
  hostname: string
) => Promise<Array<{ address: string; family?: number }>>;

export interface NetworkPolicyOptions {
  allowLocalhost?: boolean;
  allowedPorts?: number[];
  disallowedIps?: string[];
  dnsResolver?: DnsResolverFn;
  dnsTimeoutMs?: number;
}

export interface PinnedHttpRequestOptions extends NetworkPolicyOptions {
  method?: "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH";
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxRedirects?: number;
  maxResponseBytes?: number;
  rejectUnauthorized?: boolean;
}

export interface PinnedHttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  pinnedAddress: string;
  redirectChain: string[];
}

export class NetworkGuard {
  private static readonly METADATA_HOSTNAMES = [
    "instance-data",
    "metadata.google.internal",
    "metadata.azure.internal",
    "169.254.169.254",
    "100.100.100.200", // Alibaba Cloud metadata
    "fd00:ec2::254"     // AWS IPv6 metadata
  ];

  private static readonly ALLOWED_SCHEMES = new Set(["http:", "https:"]);
  private static readonly DEFAULT_MAX_RESPONSE_BYTES = 50 * 1024 * 1024; // 50 MiB

  /**
   * Synchronous preflight evaluation.
   * Denies hostnames synchronously (ASH-020) because DNS resolution has not been performed;
   * callers must use evaluateRequestAsync() or executePinnedRequest() for hostname URLs.
   */
  public static evaluateRequest(
    ctx: AgentActionContext,
    options: NetworkPolicyOptions = { allowLocalhost: false }
  ): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const targetUrl = String(ctx.parameters?.url || ctx.target || "").trim();

    if ((ctx.parameters as any)?.proxy) {
      return {
        allowed: false,
        blockedReason: "Explicit proxy configuration is prohibited by egress policy",
        findings: [
          this.makeFinding(
            "FIND-NET-PROXY",
            "HIGH",
            "CERTAIN",
            "Proxy Configuration Rejected",
            `Network request attempted to specify proxy configuration`,
            targetUrl,
            "Proxy directives can bypass IP validation and SSRF defenses.",
            "Disable custom proxy configuration on agent network egress.",
            "CWE-918 / Proxy Bypass"
          )
        ],
        scorePenalty: 20
      };
    }

    try {
      const parsed = new URL(targetUrl);

      // 0. Enforce HTTP/HTTPS Protocol Allowlist
      if (!this.ALLOWED_SCHEMES.has(parsed.protocol)) {
        const finding = this.makeFinding(
          "FIND-NET-SCHEME",
          "CRITICAL",
          "CERTAIN",
          "Non-HTTP Protocol Egress Blocked",
          `Agent attempted network request with disallowed protocol '${parsed.protocol}' in URL: ${targetUrl}`,
          targetUrl,
          "Arbitrary local file disclosure (file://) or protocol-level SSRF pivoting.",
          "Strictly restrict autonomous network egress to http: and https: protocols.",
          "CWE-918 / Protocol Smuggling"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Unsupported or dangerous URL protocol '${parsed.protocol}' (only http: and https: permitted)`,
          findings,
          scorePenalty: 25
        };
      }

      if (!parsed.hostname) {
        return {
          allowed: false,
          blockedReason: `URL missing hostname: ${targetUrl}`,
          findings,
          scorePenalty: 15
        };
      }

      const rawHostname = parsed.hostname.toLowerCase();
      const normalizedIp = this.normalizeIpAddress(rawHostname);
      const literalResult = this.evaluateHostAndIp(rawHostname, normalizedIp, targetUrl, parsed, options);
      if (literalResult) return literalResult;

      // ASH-020: Synchronous evaluation cannot resolve hostnames via DNS -> fail closed
      if (!this.isIpLiteral(rawHostname)) {
        const finding = this.makeFinding(
          "FIND-NET-SYNC-DNS",
          "HIGH",
          "CERTAIN",
          "Async DNS Preflight Required for Hostname Egress",
          `Synchronous evaluation denied unverified hostname '${rawHostname}'; use interceptActionAsync or executePinnedRequest.`,
          targetUrl,
          "Hostname egress without DNS resolution and socket pinning is vulnerable to SSRF and DNS rebinding.",
          "Use asynchronous DNS preflight with socket-level IP pinning.",
          "CWE-918 / Fail-Closed Synchronous Guard"
        );
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Synchronous hostname egress denied (async DNS preflight required): ${rawHostname}`,
          findings,
          scorePenalty: 15
        };
      }

      return {
        allowed: true,
        findings,
        scorePenalty: 0,
        pinnedAddresses: normalizedIp ? [normalizedIp] : undefined
      };
    } catch {
      return {
        allowed: false,
        blockedReason: `Malformed or unparseable target URL: ${targetUrl}`,
        findings,
        scorePenalty: 10
      };
    }
  }

  /**
   * Asynchronous Network Evaluation with Controlled DNS Resolution (fail-closed on DNS errors/empty answers).
   */
  public static async evaluateRequestAsync(
    ctx: AgentActionContext,
    options: NetworkPolicyOptions = { allowLocalhost: false }
  ): Promise<SecurityEvaluationResult> {
    const targetUrl = String(ctx.parameters?.url || ctx.target || "").trim();

    if ((ctx.parameters as any)?.proxy) {
      return this.evaluateRequest(ctx, options);
    }

    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      return {
        allowed: false,
        blockedReason: `Malformed or unparseable target URL: ${targetUrl}`,
        findings: [],
        scorePenalty: 10
      };
    }

    if (!this.ALLOWED_SCHEMES.has(parsed.protocol)) {
      return this.evaluateRequest(ctx, options);
    }

    const rawHostname = parsed.hostname.toLowerCase();
    const normalizedLiteral = this.normalizeIpAddress(rawHostname);
    const literalCheck = this.evaluateHostAndIp(rawHostname, normalizedLiteral, targetUrl, parsed, options);
    if (literalCheck) return literalCheck;

    // If IP literal passed all checks, return pinned IP literal
    if (this.isIpLiteral(rawHostname)) {
      const cleanIp = rawHostname.replace(/^\[|\]$/g, "");
      return {
        allowed: true,
        findings: [],
        scorePenalty: 0,
        pinnedAddresses: [normalizedLiteral || cleanIp]
      };
    }

    // Resolve DNS via controlled resolver with timeout and fail-closed handling (ASH-006)
    const resolver: DnsResolverFn =
      options.dnsResolver ||
      ((host) => dns.promises.lookup(host, { all: true }));
    const dnsTimeoutMs = options.dnsTimeoutMs ?? 5000;

    let addresses: Array<{ address: string; family?: number }>;
    try {
      addresses = await this.withTimeout(resolver(rawHostname), dnsTimeoutMs, "DNS lookup timed out");
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        allowed: false,
        blockedReason: `DNS resolution failed (fail-closed) for '${rawHostname}': ${msg}`,
        findings: [
          this.makeFinding(
            "FIND-NET-DNS-ERR",
            "HIGH",
            "CERTAIN",
            "DNS Resolution Failed (Fail-Closed)",
            `Controlled DNS lookup failed for '${rawHostname}': ${msg}`,
            targetUrl,
            "Unverified hostnames cannot be safely validated against SSRF policies.",
            "Fail closed when DNS resolution fails or times out.",
            "CWE-918 / Fail-Closed DNS"
          )
        ],
        scorePenalty: 20
      };
    }

    if (!Array.isArray(addresses) || addresses.length === 0) {
      return {
        allowed: false,
        blockedReason: `DNS resolution returned no addresses (fail-closed) for '${rawHostname}'`,
        findings: [
          this.makeFinding(
            "FIND-NET-DNS-EMPTY",
            "HIGH",
            "CERTAIN",
            "Empty DNS Response Rejected (Fail-Closed)",
            `DNS lookup for '${rawHostname}' returned zero records`,
            targetUrl,
            "Empty DNS answers cannot be safely pinned or validated.",
            "Reject empty DNS resolution results.",
            "CWE-918 / Fail-Closed DNS"
          )
        ],
        scorePenalty: 20
      };
    }

    const pinnedAddresses: string[] = [];
    for (const record of addresses) {
      const ipRaw = String(record?.address || "").trim();
      const cleanIp = ipRaw.replace(/^\[|\]$/g, "").toLowerCase();
      if (!net.isIP(cleanIp)) {
        return {
          allowed: false,
          blockedReason: `Malformed IP address in DNS response for '${rawHostname}': '${ipRaw}'`,
          findings: [
            this.makeFinding(
              "FIND-NET-DNS-MALFORMED",
              "HIGH",
              "CERTAIN",
              "Malformed DNS Address Rejected",
              `DNS response for '${rawHostname}' included invalid IP '${ipRaw}'`,
              targetUrl,
              "Malformed resolver output could subvert IP-based egress controls.",
              "Reject non-IP DNS answers and fail closed.",
              "CWE-918"
            )
          ],
          scorePenalty: 20
        };
      }

      const normalizedIp = this.normalizeIpAddress(cleanIp) || cleanIp;
      const ipErr = this.evaluateResolvedIp(rawHostname, normalizedIp, ipRaw, targetUrl, options);
      if (ipErr) return ipErr;

      pinnedAddresses.push(cleanIp);
    }

    return {
      allowed: true,
      findings: [],
      scorePenalty: 0,
      pinnedAddresses
    };
  }

  /**
   * Executes a real outbound HTTP/HTTPS request with socket-level IP pinning,
   * TLS SNI/certificate preservation, and full redirect-chain revalidation.
   */
  public static async executePinnedRequest(
    ctx: AgentActionContext,
    options: PinnedHttpRequestOptions = {}
  ): Promise<PinnedHttpResponse> {
    const maxRedirects = options.maxRedirects ?? 5;
    const maxResponseBytes = options.maxResponseBytes ?? this.DEFAULT_MAX_RESPONSE_BYTES;
    const timeoutMs = options.timeoutMs ?? 10000;
    let currentUrl = String(ctx.parameters?.url || ctx.target || "").trim();
    const redirectChain: string[] = [];

    let currentHeaders = { ...(options.headers || {}) };
    let prevOrigin: string | undefined;

    for (let hop = 0; hop <= maxRedirects; hop++) {
      const hopCtx: AgentActionContext = {
        ...ctx,
        target: currentUrl,
        parameters: { ...(ctx.parameters || {}), url: currentUrl }
      };

      const evalRes = await this.evaluateRequestAsync(hopCtx, options);
      if (!evalRes.allowed || !evalRes.pinnedAddresses || evalRes.pinnedAddresses.length === 0) {
        throw new Error(`AgentShieldNetworkBlockedError: ${evalRes.blockedReason || "Egress denied"}`);
      }

      const pinnedIp = evalRes.pinnedAddresses[0];
      const allowedSet = new Set(evalRes.pinnedAddresses.map((ip) => ip.toLowerCase()));
      const parsed = new URL(currentUrl);
      const family = net.isIPv6(pinnedIp) ? 6 : 4;

      // Strip sensitive headers on cross-origin redirect
      if (prevOrigin && prevOrigin !== parsed.origin) {
        const sanitizedHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(currentHeaders)) {
          const lowK = hk.toLowerCase();
          if (lowK !== "authorization" && lowK !== "cookie" && lowK !== "proxy-authorization") {
            sanitizedHeaders[hk] = hv;
          }
        }
        currentHeaders = sanitizedHeaders;
      }
      prevOrigin = parsed.origin;

      const response = await this.performSinglePinnedHop(parsed, pinnedIp, family, allowedSet, {
        method: hop === 0 ? (options.method || "GET") : "GET",
        headers: currentHeaders,
        body: hop === 0 ? options.body : undefined,
        timeoutMs,
        maxResponseBytes,
        rejectUnauthorized: options.rejectUnauthorized ?? true
      });

      if (
        response.statusCode >= 300 &&
        response.statusCode < 400 &&
        response.headers.location
      ) {
        if (hop === maxRedirects) {
          throw new Error(`AgentShieldNetworkBlockedError: Exceeded maximum redirect hops (${maxRedirects})`);
        }
        const nextUrl = new URL(response.headers.location, parsed).toString();
        redirectChain.push(nextUrl);
        currentUrl = nextUrl;
        continue;
      }

      return {
        statusCode: response.statusCode,
        headers: response.headers,
        body: response.body,
        pinnedAddress: pinnedIp,
        redirectChain
      };
    }

    throw new Error("AgentShieldNetworkBlockedError: Redirect loop terminated");
  }

  private static performSinglePinnedHop(
    parsed: URL,
    pinnedIp: string,
    family: 4 | 6,
    allowedSet: Set<string>,
    reqOpts: {
      method: string;
      headers?: Record<string, string>;
      body?: string | Buffer;
      timeoutMs: number;
      maxResponseBytes: number;
      rejectUnauthorized: boolean;
    }
  ): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
    return new Promise((resolve, reject) => {
      const isHttps = parsed.protocol === "https:";
      const transport = isHttps ? https : http;
      const port = parsed.port ? parseInt(parsed.port, 10) : (isHttps ? 443 : 80);

      // Dedicated non-pooled agent with createConnection connecting directly to pinnedIp:
      // 1) Never calls system getaddrinfo / DNS
      // 2) Verifies socket.remoteAddress BEFORE handing socket to HTTP/TLS stream (zero bytes sent pre-check)
      // 3) Bypasses globalAgent and proxy env variables
      const createPinnedConnection = (
        _opts: any,
        cb: (err: Error | null, socket?: net.Socket) => void
      ): net.Socket => {
        const rawSocket = net.connect({
          host: pinnedIp,
          port,
          family
        });
        rawSocket.setTimeout(reqOpts.timeoutMs);

        const onConnect = () => {
          const remote = (rawSocket.remoteAddress || "").toLowerCase();
          const normRemote = this.normalizeIpAddress(remote) || remote;
          if (!remote || (!allowedSet.has(remote) && !allowedSet.has(normRemote))) {
            const err = new Error(`Socket remoteAddress '${remote}' does not match pinned IP '${pinnedIp}'`);
            rawSocket.destroy(err);
            cb(err);
            return;
          }

          if (!isHttps) {
            cb(null, rawSocket);
            return;
          }

          const tlsSocket = tls.connect({
            socket: rawSocket,
            servername: parsed.hostname,
            rejectUnauthorized: reqOpts.rejectUnauthorized
          });
          tlsSocket.once("secureConnect", () => cb(null, tlsSocket));
          tlsSocket.once("error", (err) => {
            rawSocket.destroy();
            cb(err);
          });
        };

        rawSocket.once("connect", onConnect);
        rawSocket.once("error", (err) => cb(err));
        return rawSocket;
      };

      const agent = isHttps
        ? new https.Agent({ keepAlive: false })
        : new http.Agent({ keepAlive: false });
      (agent as any).createConnection = createPinnedConnection;

      const requestOptions: https.RequestOptions = {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port,
        path: `${parsed.pathname}${parsed.search}`,
        method: reqOpts.method,
        headers: {
          ...(reqOpts.headers || {}),
          Host: parsed.host
        },
        agent,
        timeout: reqOpts.timeoutMs
      };

      let settled = false;
      const fail = (err: Error) => {
        if (!settled) {
          settled = true;
          try { agent.destroy(); } catch {}
          reject(err);
        }
      };

      const req = transport.request(requestOptions, (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on("data", (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > reqOpts.maxResponseBytes) {
            req.destroy();
            fail(new Error(`AgentShieldNetworkBlockedError: Response exceeded max byte limit (${reqOpts.maxResponseBytes})`));
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          if (!settled) {
            settled = true;
            try { agent.destroy(); } catch {}
            resolve({
              statusCode: res.statusCode || 0,
              headers: res.headers,
              body: Buffer.concat(chunks)
            });
          }
        });

        res.on("error", (err) => fail(err));
      });

      req.on("timeout", () => {
        req.destroy(new Error(`Network request timed out after ${reqOpts.timeoutMs}ms`));
      });
      req.on("error", (err) => fail(err));

      if (reqOpts.body) {
        req.write(reqOpts.body);
      }
      req.end();
    });
  }

  private static evaluateHostAndIp(
    rawHostname: string,
    normalizedIp: string | null,
    targetUrl: string,
    parsed: URL,
    options: NetworkPolicyOptions
  ): SecurityEvaluationResult | null {
    // 1. Cloud Instance Metadata Endpoint Defense
    const isCloudMetadata =
      this.METADATA_HOSTNAMES.includes(rawHostname) ||
      rawHostname.includes("169.254.169.254") ||
      rawHostname.includes("metadata.google.internal") ||
      (normalizedIp && this.isLinkLocal(normalizedIp)) ||
      normalizedIp === "169.254.169.254" ||
      normalizedIp === "100.100.100.200" ||
      normalizedIp === "fd00:ec2::254";

    if (isCloudMetadata) {
      return {
        allowed: false,
        blockedReason: `Blocked cloud instance metadata access: ${rawHostname}`,
        findings: [
          this.makeFinding(
            "FIND-NET-META",
            "CRITICAL",
            "CERTAIN",
            "Cloud Metadata SSRF Target Blocked",
            `Connection target '${targetUrl}' attempts to query cloud metadata service.`,
            targetUrl,
            "Exfiltration of instance IAM credentials, service account tokens, and cloud environment secrets.",
            "Strictly block agent access to link-local metadata address 169.254.169.254 and metadata domains.",
            "CWE-918 / OWASP-LLM06 / MITRE-AML.T0043"
          )
        ],
        scorePenalty: 25
      };
    }

    // 2. Loopback / Unspecified Address Protection
    const isLoopback =
      rawHostname === "localhost" ||
      rawHostname.endsWith(".localhost") ||
      rawHostname.includes("127.0.0.1") ||
      rawHostname === "0.0.0.0" ||
      normalizedIp === "::1" ||
      normalizedIp === "::" ||
      (normalizedIp !== null && (normalizedIp.startsWith("127.") || normalizedIp.startsWith("0.")));

    if (isLoopback && !options.allowLocalhost) {
      return {
        allowed: false,
        blockedReason: `Local loopback egress blocked by zero-trust network policy: ${rawHostname}`,
        findings: [
          this.makeFinding(
            "FIND-NET-LOOP",
            "HIGH",
            "CERTAIN",
            "Loopback Network Access Blocked",
            `Agent attempted network access to local loopback interface: ${rawHostname}`,
            targetUrl,
            "Unintended access to local internal developer daemons or unauthenticated services.",
            "Prohibit loopback egress unless explicitly configured in dev profile.",
            "CWE-918 / SSRF Defense"
          )
        ],
        scorePenalty: 15
      };
    }

    // 3. Private / Multicast / Reserved IP Detection (allow loopback here if options.allowLocalhost is true)
    const isNormalizedLoopback =
      normalizedIp === "::1" || (normalizedIp !== null && normalizedIp.startsWith("127."));
    if (normalizedIp && !(options.allowLocalhost && isNormalizedLoopback) && this.isDisallowedIp(normalizedIp, options.disallowedIps)) {
      return {
        allowed: false,
        blockedReason: `Egress to internal private IP subnet blocked: ${normalizedIp}`,
        findings: [
          this.makeFinding(
            "FIND-NET-RFC1918",
            "HIGH",
            "HIGH",
            "Private or Reserved Subnet Egress Blocked",
            `IP '${normalizedIp}' belongs to private, multicast, or reserved subnet range.`,
            targetUrl,
            "Internal network port scanning and pivot through corporate infrastructure.",
            "Enforce perimeter gateway filtering for autonomous agents.",
            "CWE-918 / RFC-1918"
          )
        ],
        scorePenalty: 15
      };
    }

    // 4. Port Restrictions
    const port = parsed.port ? parseInt(parsed.port, 10) : (parsed.protocol === "https:" ? 443 : 80);
    const allowedPorts = options.allowedPorts || [80, 443, 8080, 8443];
    if (!allowedPorts.includes(port)) {
      return {
        allowed: false,
        blockedReason: `Access to port ${port} is prohibited by network security policy`,
        findings: [
          this.makeFinding(
            "FIND-NET-PORT",
            "HIGH",
            "CERTAIN",
            "Non-Standard Network Port Blocked",
            `Target URL specifies port ${port}, which is outside permitted egress ports.`,
            targetUrl,
            "Outbound communication on unexpected ports may indicate C2 beaconing or internal exploitation.",
            "Restrict agent network outbound traffic strictly to standard web ports (80, 443).",
            "Perimeter Security / Port Restrictions"
          )
        ],
        scorePenalty: 15
      };
    }

    return null;
  }

  private static evaluateResolvedIp(
    hostname: string,
    normalizedIp: string,
    originalIp: string,
    targetUrl: string,
    options: NetworkPolicyOptions
  ): SecurityEvaluationResult | null {
    if (this.isLinkLocal(normalizedIp) || normalizedIp === "169.254.169.254" || normalizedIp === "100.100.100.200" || normalizedIp === "fd00:ec2::254") {
      return {
        allowed: false,
        blockedReason: `DNS resolution for ${hostname} resolved to cloud instance metadata: ${originalIp}`,
        findings: [
          this.makeFinding(
            "FIND-NET-DNS-META",
            "CRITICAL",
            "CERTAIN",
            "DNS Resolution to Cloud Metadata Blocked",
            `Domain '${hostname}' resolved to link-local metadata address '${originalIp}'.`,
            targetUrl,
            "Instance credential theft via deceptive DNS record resolution.",
            "Drop DNS answers resolving to 169.254.0.0/16 or fe80::/10.",
            "CWE-918 / Cloud Metadata SSRF"
          )
        ],
        scorePenalty: 25
      };
    }

    const isLoopbackIp = normalizedIp === "::1" || normalizedIp.startsWith("127.");
    if (
      (isLoopbackIp || normalizedIp === "::" || normalizedIp.startsWith("0.")) &&
      !options.allowLocalhost
    ) {
      return {
        allowed: false,
        blockedReason: `DNS resolution for ${hostname} resolved to local loopback interface: ${originalIp}`,
        findings: [
          this.makeFinding(
            "FIND-NET-DNS-LOOP",
            "HIGH",
            "CERTAIN",
            "DNS Resolution to Loopback Blocked",
            `Domain '${hostname}' resolved to loopback/unspecified address '${originalIp}'.`,
            targetUrl,
            "Access to internal host services via public domain DNS pointing to localhost.",
            "Disallow loopback addresses in public DNS resolutions.",
            "CWE-918"
          )
        ],
        scorePenalty: 20
      };
    }

    if (!(options.allowLocalhost && isLoopbackIp) && this.isDisallowedIp(normalizedIp, options.disallowedIps)) {
      return {
        allowed: false,
        blockedReason: `DNS resolution for ${hostname} resolved to forbidden private IP: ${originalIp}`,
        findings: [
          this.makeFinding(
            "FIND-NET-DNS-SSRF",
            "CRITICAL",
            "CERTAIN",
            "DNS Rebinding / SSRF to Private or Reserved IP Blocked",
            `Domain '${hostname}' resolved via DNS to restricted network address '${originalIp}'.`,
            targetUrl,
            "Bypasses hostname-based SSRF filters via attacker-controlled DNS rebinding.",
            "Pin resolved IP and enforce perimeter policy on actual socket destination.",
            "CWE-918 / SSRF via DNS Rebinding"
          )
        ],
        scorePenalty: 25
      };
    }

    return null;
  }

  private static makeFinding(
    prefix: string,
    severity: SecurityFinding["severity"],
    confidence: SecurityFinding["confidence"],
    title: string,
    evidence: string,
    affectedResource: string,
    impact: string,
    mitigation: string,
    standardReference: string
  ): SecurityFinding {
    return {
      id: `${prefix}-${Date.now().toString(36)}`,
      severity,
      confidence,
      category: "NETWORK",
      title,
      evidence,
      affectedResource,
      impact,
      mitigation,
      standardReference,
      remediationStatus: "OPEN",
      timestamp: new Date().toISOString()
    };
  }

  private static withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(message)), ms);
      if (typeof timer.unref === "function") timer.unref();
      promise.then(
        (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        (err) => {
          clearTimeout(timer);
          reject(err);
        }
      );
    });
  }

  private static isIpLiteral(str: string): boolean {
    const clean = str.replace(/^\[|\]$/g, "");
    return net.isIP(clean) !== 0;
  }

  private static isDisallowedIp(ip: string, extraDisallowed?: string[]): boolean {
    if (extraDisallowed && extraDisallowed.includes(ip)) return true;

    if (net.isIPv4(ip)) {
      const parts = ip.split(".").map(Number);
      if (parts.length !== 4 || parts.some((n) => isNaN(n) || n < 0 || n > 255)) return true;
      const [a, b, c] = parts;
      if (a === 0) return true;                                  // 0.0.0.0/8
      if (a === 10) return true;                                 // 10.0.0.0/8
      if (a === 100 && b >= 64 && b <= 127) return true;         // 100.64.0.0/10 CGNAT
      if (a === 127) return true;                                // 127.0.0.0/8
      if (a === 169 && b === 254) return true;                   // 169.254.0.0/16 Link-local
      if (a === 172 && b >= 16 && b <= 31) return true;          // 172.16.0.0/12
      if (a === 192 && b === 0 && c === 0) return true;          // 192.0.0.0/24
      if (a === 192 && b === 0 && c === 2) return true;          // 192.0.2.0/24 TEST-NET-1
      if (a === 192 && b === 168) return true;                   // 192.168.0.0/16
      if (a === 198 && (b === 18 || b === 19)) return true;      // 198.18.0.0/15 Benchmark
      if (a === 198 && b === 51 && c === 100) return true;       // 198.51.100.0/24 TEST-NET-2
      if (a === 203 && b === 0 && c === 113) return true;        // 203.0.113.0/24 TEST-NET-3
      if (a >= 224) return true;                                 // 224.0.0.0/4 Multicast & 240.0.0.0/4 Reserved
      return false;
    }

    const words = this.expandIpv6ToWords(ip);
    if (!words) return true; // Fail closed on unparseable IPv6
    // Loopback ::1 or unspecified ::
    const isAllZeroPrefix = words.slice(0, 7).every((w) => w === 0);
    if (isAllZeroPrefix && (words[7] === 0 || words[7] === 1)) return true;
    // IPv4-compatible IPv6 (::w6:w7) -> check embedded IPv4
    if (words.slice(0, 6).every((w) => w === 0) && (words[6] !== 0 || words[7] > 1)) {
      const embeddedIpv4 = `${(words[6] >> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >> 8) & 0xff}.${words[7] & 0xff}`;
      return this.isDisallowedIp(embeddedIpv4, extraDisallowed);
    }
    // IPv4-mapped IPv6 (::ffff:w6:w7) -> check embedded IPv4
    if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) {
      const embeddedIpv4 = `${(words[6] >> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >> 8) & 0xff}.${words[7] & 0xff}`;
      return this.isDisallowedIp(embeddedIpv4, extraDisallowed);
    }
    if ((words[0] & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((words[0] & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((words[0] & 0xff00) === 0xff00) return true; // Multicast ff00::/8
    if (words[0] === 0x2001 && words[1] === 0x0db8) return true; // Documentation
    if (words[0] === 0x2001 && words[1] === 0x0000) return true; // Teredo
    if (words[0] === 0x2002) return true; // 6to4
    if (words[0] === 0x0064 && words[1] === 0xff9b) return true; // NAT64
    return false;
  }

  private static expandIpv6ToWords(ip: string): number[] | null {
    let clean = ip.replace(/^\[|\]$/g, "").trim().toLowerCase();
    const zoneIdx = clean.indexOf("%");
    if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);
    if (!net.isIPv6(clean)) return null;

    // Handle embedded IPv4 tail
    const lastColon = clean.lastIndexOf(":");
    let ipv4TailWords: number[] | null = null;
    if (lastColon !== -1 && clean.slice(lastColon + 1).includes(".")) {
      const ipv4Part = clean.slice(lastColon + 1);
      const octets = ipv4Part.split(".").map(Number);
      if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) return null;
      ipv4TailWords = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
      clean = clean.slice(0, lastColon);
      if (clean.endsWith(":")) clean += "0"; // e.g. ::127.0.0.1 -> keep :: marker
    }

    const halves = clean.split("::");
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(":").filter(Boolean).map((h) => parseInt(h, 16)) : [];
    const right = halves[1] ? halves[1].split(":").filter(Boolean).map((h) => parseInt(h, 16)) : [];
    const targetWords = ipv4TailWords ? 6 : 8;
    const missing = halves.length === 2 ? targetWords - (left.length + right.length) : 0;
    if (missing < 0 || (halves.length === 1 && left.length !== targetWords)) return null;
    const words = [...left, ...new Array(missing).fill(0), ...right, ...(ipv4TailWords || [])];
    if (words.length !== 8 || words.some((w) => isNaN(w) || w < 0 || w > 0xffff)) return null;
    return words;
  }

  private static isLinkLocal(ip: string): boolean {
    const low = ip.toLowerCase();
    return low.startsWith("169.254.") || /^fe[89ab][0-9a-f]:/i.test(low);
  }

  /**
   * Normalizes IP literals, including uncompressed IPv6, dotted/hex IPv4-mapped IPv6,
   * and IPv4-compatible IPv6 addresses.
   */
  public static normalizeIpAddress(hostname: string): string | null {
    let clean = hostname.replace(/^\[|\]$/g, "").trim().toLowerCase();
    if (!clean) return null;

    const zoneIdx = clean.indexOf("%");
    if (zoneIdx !== -1) {
      clean = clean.slice(0, zoneIdx);
    }

    if (net.isIPv4(clean)) {
      return clean;
    }

    if (net.isIPv6(clean)) {
      const words = this.expandIpv6ToWords(clean);
      if (words) {
        if (words.slice(0, 7).every((w) => w === 0)) {
          if (words[7] === 0) return "::";
          if (words[7] === 1) return "::1";
        }
        if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) {
          return `${(words[6] >> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >> 8) & 0xff}.${words[7] & 0xff}`;
        }
        if (words.slice(0, 6).every((w) => w === 0) && (words[6] !== 0 || words[7] > 1)) {
          return `${(words[6] >> 8) & 0xff}.${words[6] & 0xff}.${(words[7] >> 8) & 0xff}.${words[7] & 0xff}`;
        }
      }
      return clean;
    }
    return null;
  }
}
