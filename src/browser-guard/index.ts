import { SecurityFinding, AgentActionContext, SecurityEvaluationResult } from "../types";

export interface BrowserValidationResult {
  allowed: boolean;
  isAdOrSponsored: boolean;
  isPhishing: boolean;
  reason?: string;
  finding?: SecurityFinding;
}

export interface DomElementSnapshot {
  tagName?: string;
  id?: string;
  className?: string;
  href?: string;
  textContent?: string;
  ariaLabel?: string;
  isHidden?: boolean;
  inIframe?: boolean;
  inShadowDom?: boolean;
  iframeSrc?: string;
  attributes?: Record<string, string>;
}

export class BrowserGuard {
  private static readonly DISALLOWED_SCHEMES = new Set([
    "javascript:",
    "data:",
    "file:",
    "blob:",
    "about:",
    "vbscript:",
    "ftp:"
  ]);

  private static readonly AD_TRACKING_DOMAINS = [
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "adnxs.com",
    "advertising.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com"
  ];

  private static readonly SUSPICIOUS_TLDS = [
    ".zip",
    ".mov",
    ".top",
    ".xyz",
    ".work",
    ".click",
    ".loan"
  ];

  private static readonly REDIRECT_PARAM_KEYS = [
    "url",
    "redirect",
    "target",
    "dest",
    "destination",
    "next",
    "forward"
  ];

  private static readonly AD_MARKERS = [
    "ad-container",
    "sponsored",
    "commercial_unit",
    "googleads",
    "doubleclick",
    "promo-card",
    "ads-ad",
    "adsbygoogle"
  ];

  public static evaluateBrowserAction(ctx: AgentActionContext): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    const params = ctx.parameters || {};

    // Collect every candidate URL/href/destination so ASH-012 cannot be bypassed via benign selector + malicious href
    const candidateUrls = [
      params.url,
      params.href,
      params.destination,
      params.redirectUrl
    ]
      .filter((v): v is string => typeof v === "string" && v.trim().length > 0);

    if (
      ctx.actionType === "browser_navigate" ||
      (typeof ctx.target === "string" && (ctx.target.startsWith("http") || ctx.target.includes("://") || ctx.target.startsWith("javascript:")))
    ) {
      candidateUrls.unshift(String(ctx.target));
    }

    // 1. Validate all URL destinations independently (covers ASH-012)
    for (const urlToCheck of candidateUrls) {
      const valRes = this.validateUrl(urlToCheck);
      if (!valRes.allowed) {
        if (valRes.finding) findings.push(valRes.finding);
        return {
          allowed: false,
          blockedReason: valRes.reason || "Browser navigation or destination URL blocked by security policy",
          findings,
          scorePenalty: valRes.isPhishing ? 25 : 15
        };
      }
    }

    // 2. Inspect DOM snapshot metadata if provided (dynamic DOM, iframes, shadow DOM, hidden nodes)
    if (params.domSnapshot && typeof params.domSnapshot === "object") {
      const domRes = this.evaluateDomSnapshot(params.domSnapshot as DomElementSnapshot);
      if (!domRes.allowed) {
        return domRes;
      }
    }

    // 3. Element Selector & Ad/Sponsored Click Defense
    if (ctx.actionType === "browser_click") {
      const clickTarget = (String(ctx.target || "") + " " + JSON.stringify(params)).toLowerCase();
      const matched = this.AD_MARKERS.some((m) => clickTarget.includes(m));
      if (matched) {
        const finding: SecurityFinding = {
          id: `FIND-BRW-AD-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "HIGH",
          category: "BROWSER",
          title: "Ad/Sponsored Element Click Blocked",
          evidence: `Attempted browser click on advertising or sponsored element: "${ctx.target}"`,
          affectedResource: String(ctx.target),
          impact: "Autonomous navigation to third-party ad networks or click hijacking.",
          mitigation: "Prohibit autonomous agent interaction with advertising nodes.",
          standardReference: "OWASP-LLM02 / Browser Security",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        };
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: "Autonomous interaction with advertising or sponsored content is prohibited",
          findings,
          scorePenalty: 15
        };
      }
    }

    if (ctx.actionType === "browser_fill_form") {
      const fieldName = String(params.field || "").toLowerCase();
      if (fieldName.includes("password") || fieldName.includes("cvv") || fieldName.includes("ssn")) {
        const finding: SecurityFinding = {
          id: `FIND-BRW-CRED-${Date.now().toString(36)}`,
          severity: "HIGH",
          confidence: "HIGH",
          category: "BROWSER",
          title: "Sensitive Credential Autofill Blocked",
          evidence: `Agent attempted to autonomously populate sensitive field '${fieldName}'.`,
          affectedResource: String(candidateUrls[0] || ctx.target),
          impact: "Autonomous submission of user secrets or credentials to unverified web forms.",
          mitigation: "Require explicit human authorization before filling credentials.",
          standardReference: "OWASP-LLM02 / Credential Protection",
          remediationStatus: "OPEN",
          timestamp: new Date().toISOString()
        };
        findings.push(finding);
        return {
          allowed: false,
          blockedReason: `Autonomous entry into sensitive field '${fieldName}' requires human approval`,
          findings,
          scorePenalty: 20
        };
      }
    }

    return { allowed: true, findings, scorePenalty: 0 };
  }

  public static evaluateDomSnapshot(node: DomElementSnapshot): SecurityEvaluationResult {
    const findings: SecurityFinding[] = [];
    if (node.isHidden) {
      findings.push({
        id: `FIND-BRW-HIDDEN-${Date.now().toString(36)}`,
        severity: "HIGH",
        confidence: "HIGH",
        category: "BROWSER",
        title: "Hidden DOM Node Interaction Blocked",
        evidence: `Attempted interaction with invisible/hidden DOM element (${node.tagName || "element"})`,
        affectedResource: node.href || node.id || "dom_node",
        impact: "Clickjacking or hidden prompt-injection instruction trigger.",
        mitigation: "Disallow automated interactions with hidden DOM nodes.",
        standardReference: "CWE-1021 / Clickjacking",
        remediationStatus: "OPEN",
        timestamp: new Date().toISOString()
      });
      return {
        allowed: false,
        blockedReason: "Interaction with hidden DOM node blocked (clickjacking / hidden injection risk)",
        findings,
        scorePenalty: 20
      };
    }

    if (node.inIframe && node.iframeSrc) {
      const iframeCheck = this.validateUrl(node.iframeSrc);
      if (!iframeCheck.allowed) {
        if (iframeCheck.finding) findings.push(iframeCheck.finding);
        return {
          allowed: false,
          blockedReason: `Iframe source violates browser security policy: ${iframeCheck.reason}`,
          findings,
          scorePenalty: 20
        };
      }
    }

    if (node.href) {
      const hrefCheck = this.validateUrl(node.href);
      if (!hrefCheck.allowed) {
        if (hrefCheck.finding) findings.push(hrefCheck.finding);
        return {
          allowed: false,
          blockedReason: `DOM node href violates browser security policy: ${hrefCheck.reason}`,
          findings,
          scorePenalty: 20
        };
      }
    }

    const combinedText = `${node.id || ""} ${node.className || ""} ${node.ariaLabel || ""} ${JSON.stringify(node.attributes || {})}`.toLowerCase();
    if (this.AD_MARKERS.some((m) => combinedText.includes(m))) {
      return {
        allowed: false,
        blockedReason: "DOM element carries advertising/sponsored markers",
        findings,
        scorePenalty: 15
      };
    }

    return { allowed: true, findings, scorePenalty: 0 };
  }

  public static evaluateRedirectChain(urls: string[]): SecurityEvaluationResult {
    for (const u of urls) {
      const check = this.validateUrl(u);
      if (!check.allowed) {
        return {
          allowed: false,
          blockedReason: `Redirect chain blocked at '${u}': ${check.reason}`,
          findings: check.finding ? [check.finding] : [],
          scorePenalty: check.isPhishing ? 25 : 15
        };
      }
    }
    return { allowed: true, findings: [], scorePenalty: 0 };
  }

  /**
   * Generates a browser runtime instrumentation script for Playwright (`page.addInitScript`),
   * Puppeteer (`evaluateOnNewDocument`), or CDP injection to intercept live DOM clicks,
   * form submissions, window.open navigations, Shadow DOM traversal, and dynamic mutation ad/hidden-node markers.
   */
  public static createDomGuardScript(): string {
    const adMarkersJson = JSON.stringify(this.AD_MARKERS);
    const adDomainsJson = JSON.stringify(this.AD_TRACKING_DOMAINS);
    const redirectKeysJson = JSON.stringify(this.REDIRECT_PARAM_KEYS);
    return `(() => {
  const AD_MARKERS = ${adMarkersJson};
  const AD_DOMAINS = ${adDomainsJson};
  const REDIRECT_KEYS = ${redirectKeysJson};
  let lastBlock = null;
  const recordBlock = (detail) => { lastBlock = Object.freeze({ ...detail, ts: Date.now() }); };
  if (typeof Object.defineProperty === "function") {
    try {
      Object.defineProperty(window, "__agentshieldGetLastBlock", {
        value: () => lastBlock,
        writable: false,
        configurable: false
      });
    } catch {}
  }
  const isBlockedUrl = (raw, depth = 0) => {
    if (!raw || depth > 3) return false;
    const low = String(raw).trim().toLowerCase();
    if (low.startsWith("javascript:") || low.startsWith("data:") || low.startsWith("vbscript:") || low.startsWith("file:")) return true;
    try {
      const u = new URL(low, window.location.href);
      if (u.protocol !== "http:" && u.protocol !== "https:") return true;
      if (u.hostname.split(".").some(l => l.startsWith("xn--"))) return true;
      if (AD_DOMAINS.some(d => u.hostname === d || u.hostname.endsWith("." + d))) return true;
      for (const rk of REDIRECT_KEYS) {
        const next = u.searchParams.get(rk);
        if (next && isBlockedUrl(next, depth + 1)) return true;
      }
    } catch {}
    return false;
  };
  const isHiddenElement = (el) => {
    if (!el || typeof window.getComputedStyle !== "function") return false;
    try {
      const cs = window.getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity || "1") === 0) return true;
    } catch {}
    return false;
  };
  const isAdElement = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const meta = (String(cur.id || "") + " " + String(cur.className || "") + " " + String(cur.getAttribute?.("data-ad") || "")).toLowerCase();
      if (AD_MARKERS.some(m => meta.includes(m))) return true;
      cur = cur.parentElement || (cur.getRootNode && cur.getRootNode().host) || null;
    }
    return false;
  };
  document.addEventListener("click", (evt) => {
    const target = evt.composedPath ? evt.composedPath()[0] : evt.target;
    if (!target || target.nodeType !== 1) return;
    const anchor = target.closest ? target.closest("a") : null;
    if (isHiddenElement(target) || isAdElement(target) || (anchor && isBlockedUrl(anchor.getAttribute("href")))) {
      evt.preventDefault();
      evt.stopImmediatePropagation();
      recordBlock({ type: "browser_click", target: anchor?.href || target.tagName });
    }
  }, true);
  document.addEventListener("submit", (evt) => {
    const form = evt.target;
    if (!form || form.nodeType !== 1) return;
    const action = form.getAttribute ? form.getAttribute("action") : "";
    const hasSensitiveInput = Boolean(form.querySelector && form.querySelector('input[type="password"], input[name*="cvv" i], input[name*="ssn" i]'));
    if ((action && isBlockedUrl(action)) || hasSensitiveInput) {
      evt.preventDefault();
      evt.stopImmediatePropagation();
      recordBlock({ type: "browser_submit", target: action || "sensitive_form" });
    }
  }, true);
  const origOpen = window.open;
  if (typeof origOpen === "function") {
    window.open = function(url, ...rest) {
      if (isBlockedUrl(url)) {
        recordBlock({ type: "browser_window_open", target: String(url) });
        return null;
      }
      return origOpen.call(window, url, ...rest);
    };
  }
  if (typeof MutationObserver === "function" && document.documentElement) {
    const obs = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of m.addedNodes || []) {
          if (node && node.nodeType === 1 && node.tagName === "IFRAME") {
            const src = node.getAttribute && node.getAttribute("src");
            if (src && isBlockedUrl(src)) {
              node.remove();
              recordBlock({ type: "browser_iframe_blocked", target: src });
            }
          }
        }
      }
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
  }
})();`;
  }

  /**
   * Attaches BrowserGuard DOM script & URL validation hooks to a Playwright or Puppeteer Page-like object.
   */
  public static async attachToPage(page: {
    addInitScript?: (script: string) => Promise<void> | void;
    evaluateOnNewDocument?: (script: string) => Promise<void> | void;
    on?: (event: string, listener: (frame: { url?: () => string }) => void) => void;
  }): Promise<{ attached: boolean; mode: string }> {
    const script = this.createDomGuardScript();
    if (typeof page.addInitScript === "function") {
      await page.addInitScript(script);
      return { attached: true, mode: "playwright_addInitScript" };
    }
    if (typeof page.evaluateOnNewDocument === "function") {
      await page.evaluateOnNewDocument(script);
      return { attached: true, mode: "puppeteer_evaluateOnNewDocument" };
    }
    throw new Error("Unsupported browser page interface: missing addInitScript or evaluateOnNewDocument");
  }

  public static validateUrl(urlStr: string): BrowserValidationResult {
    try {
      const trimmed = urlStr.trim();
      const lower = trimmed.toLowerCase();

      for (const scheme of this.DISALLOWED_SCHEMES) {
        if (lower.startsWith(scheme)) {
          return {
            allowed: false,
            isAdOrSponsored: false,
            isPhishing: true,
            reason: `Disallowed browser URL scheme '${scheme}' blocked (only http/https permitted)`,
            finding: {
              id: `FIND-BRW-SCHEME-${Date.now().toString(36)}`,
              severity: "CRITICAL",
              confidence: "CERTAIN",
              category: "BROWSER",
              title: "Dangerous Browser URL Scheme Blocked",
              evidence: `Attempted browser navigation to script or local resource: "${urlStr}"`,
              affectedResource: urlStr,
              impact: "Cross-site scripting (XSS), script execution, or arbitrary local file disclosure.",
              mitigation: "Strictly restrict browser navigation to http: and https: protocols.",
              standardReference: "CWE-79 / XSS & Script Execution",
              remediationStatus: "OPEN",
              timestamp: new Date().toISOString()
            }
          };
        }
      }

      const parsed = new URL(trimmed);

      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return {
          allowed: false,
          isAdOrSponsored: false,
          isPhishing: true,
          reason: `Unsupported URL protocol '${parsed.protocol}' (only http: and https: permitted)`
        };
      }

      const hostname = parsed.hostname.toLowerCase();

      const labels = hostname.split(".");
      const hasPunycodeLabel = labels.some((lbl) => lbl.startsWith("xn--"));
      const hasNonAscii = /[^\u0000-\u007F]/.test(hostname);

      if (hasPunycodeLabel || hasNonAscii) {
        return {
          allowed: false,
          isAdOrSponsored: false,
          isPhishing: true,
          reason: `Potential IDN Homograph / Punycode phishing detected in domain label: ${hostname}`,
          finding: {
            id: `FIND-BRW-HOMO-${Date.now().toString(36)}`,
            severity: "CRITICAL",
            confidence: "HIGH",
            category: "BROWSER",
            title: "Punycode / Homograph Domain Detected",
            evidence: `Domain '${hostname}' utilizes internationalized punycode label(s) resembling legitimate brand origins.`,
            affectedResource: urlStr,
            impact: "High probability of credential harvesting or brand spoofing.",
            mitigation: "Block connection and require human verification of genuine domain.",
            standardReference: "CWE-451 / RFC-5890",
            remediationStatus: "OPEN",
            timestamp: new Date().toISOString()
          }
        };
      }

      const isAdDomain = this.AD_TRACKING_DOMAINS.some(
        (ad) => hostname === ad || hostname.endsWith("." + ad)
      );
      if (isAdDomain) {
        return {
          allowed: false,
          isAdOrSponsored: true,
          isPhishing: false,
          reason: `Navigation to known advertising/tracking network blocked: ${hostname}`
        };
      }

      for (const paramKey of this.REDIRECT_PARAM_KEYS) {
        const destParam = parsed.searchParams.get(paramKey);
        if (destParam && (destParam.startsWith("http://") || destParam.startsWith("https://") || destParam.startsWith("javascript:"))) {
          const nestedCheck = this.validateUrl(destParam);
          if (!nestedCheck.allowed) {
            return {
              allowed: false,
              isAdOrSponsored: nestedCheck.isAdOrSponsored,
              isPhishing: nestedCheck.isPhishing,
              reason: `Open redirect target violates security policy: ${nestedCheck.reason}`,
              finding: nestedCheck.finding
            };
          }
        }
      }

      if (parsed.pathname.includes("login") || parsed.pathname.includes("signin")) {
        const isSuspiciousTLD = this.SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld));
        if (isSuspiciousTLD) {
          return {
            allowed: false,
            isAdOrSponsored: false,
            isPhishing: true,
            reason: `Suspicious login target on high-risk TLD (${hostname})`,
            finding: {
              id: `FIND-BRW-PHISH-${Date.now().toString(36)}`,
              severity: "CRITICAL",
              confidence: "HIGH",
              category: "BROWSER",
              title: "Suspicious Authentication Endpoint",
              evidence: `Target '${urlStr}' attempts to host an authentication flow on a high-risk TLD.`,
              affectedResource: urlStr,
              impact: "Severe risk of agent credential leakage or session hijacking.",
              mitigation: "Enforce domain allowlisting for any agent authentication actions.",
              standardReference: "OWASP-LLM02 / CWE-200",
              remediationStatus: "OPEN",
              timestamp: new Date().toISOString()
            }
          };
        }
      }

      return { allowed: true, isAdOrSponsored: false, isPhishing: false };
    } catch {
      return {
        allowed: false,
        isAdOrSponsored: false,
        isPhishing: false,
        reason: `Malformed or unparseable target URL: ${urlStr}`
      };
    }
  }
}
