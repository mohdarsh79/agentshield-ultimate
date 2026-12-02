import {
  SecurityFinding,
  SecurityScoreReport,
  Severity,
  SecurityCategory,
  ScanCoverageInfo,
  AssuranceAssessment
} from "../types";

export class RiskEngine {
  private static readonly WEIGHTS: Record<Severity, number> = {
    CRITICAL: 25,
    HIGH: 15,
    MEDIUM: 5,
    LOW: 1,
    INFORMATIONAL: 0
  };

  private static readonly REQUIRED_STATIC_SCANNERS = [
    "SkillScanner",
    "McpGuard",
    "DownloadGuard",
    "SecretGuard"
  ];

  public static calculateReport(
    findings: SecurityFinding[],
    coverage?: ScanCoverageInfo,
    options: { enforcementCoverage?: string[]; unverifiedCapabilities?: string[] } = {}
  ): SecurityScoreReport {
    const bySeverity: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0
    };

    const byCategory: Record<SecurityCategory, number> = {
      CREDENTIAL: 0,
      PROMPT_INJECTION: 0,
      BROWSER: 0,
      FILESYSTEM: 0,
      NETWORK: 0,
      COMMAND: 0,
      MCP: 0,
      SKILL: 0,
      DOWNLOAD: 0,
      SUPPLY_CHAIN: 0,
      CONFIGURATION: 0,
      APPROVAL: 0
    };

    // Deduplicate identical active findings (category|title|affectedResource) to prevent inflation,
    // while retaining highest severity for the deduplicated key.
    const dedupMap = new Map<string, SecurityFinding>();
    const severityRank: Record<Severity, number> = {
      CRITICAL: 5,
      HIGH: 4,
      MEDIUM: 3,
      LOW: 2,
      INFORMATIONAL: 1
    };

    let actionRequiredCount = 0;

    for (const f of findings) {
      // Only REMEDIATED or IGNORED findings stop counting as active risk; ACTION_REQUIRED remains unresolved!
      if (f.remediationStatus === "REMEDIATED" || f.remediationStatus === "IGNORED") {
        continue;
      }
      if (f.remediationStatus === "ACTION_REQUIRED") {
        actionRequiredCount++;
      }

      const key = `${f.category}|${f.title}|${f.affectedResource}`;
      const existing = dedupMap.get(key);
      if (!existing || severityRank[f.severity] > severityRank[existing.severity]) {
        dedupMap.set(key, f);
      }
    }

    let totalPenalty = 0;
    for (const f of dedupMap.values()) {
      bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
      byCategory[f.category] = (byCategory[f.category] || 0) + 1;
      totalPenalty += this.WEIGHTS[f.severity];
    }

    // Coverage assessment
    let detectionCoverage = 100;
    let coveragePenaltyApplied = 0;
    const missingScanners: string[] = [];

    if (coverage) {
      const activeSet = new Set(coverage.scannersActive || []);
      for (const req of this.REQUIRED_STATIC_SCANNERS) {
        if (!activeSet.has(req)) {
          missingScanners.push(req);
        }
      }
      const totalFiles = coverage.filesInspected + coverage.filesSkipped;
      const fileRatio = totalFiles > 0 ? coverage.filesInspected / totalFiles : 1;
      const scannerRatio =
        (this.REQUIRED_STATIC_SCANNERS.length - missingScanners.length) /
        this.REQUIRED_STATIC_SCANNERS.length;
      detectionCoverage = Math.round(scannerRatio * (0.5 + 0.5 * fileRatio) * 100);

      if (missingScanners.length > 0) {
        coveragePenaltyApplied += missingScanners.length * 10;
      }
      if (coverage.filesInspected === 0 && coverage.filesSkipped > 0) {
        coveragePenaltyApplied += 25;
      }
      if (coverage.scannersUnavailable && coverage.scannersUnavailable.length > 0) {
        coveragePenaltyApplied += coverage.scannersUnavailable.length * 10;
      }
    }

    const score = Math.max(0, 100 - totalPenalty - coveragePenaltyApplied);
    let grade = this.computeGrade(score, bySeverity);

    // Do not allow an A+/A grade when required scanners are missing or zero files were inspected despite skipped files
    if (coverage && (missingScanners.length > 0 || (coverage.filesInspected === 0 && coverage.filesSkipped > 0))) {
      if (grade === "A+" || grade === "A") {
        grade = "C";
      }
    }

    const enforcementCoverage = options.enforcementCoverage || [];
    const unverifiedCapabilities = options.unverifiedCapabilities || [
      ...(missingScanners.length > 0 ? [`Missing static scanners: ${missingScanners.join(", ")}`] : []),
      ...(coverage?.scannersUnavailable || []),
      "OS-level kernel sandbox / mount namespaces require external container/OS runtime",
      "Live browser DOM interception requires attaching BrowserGuard DOM script to a browser page"
    ];

    const assurance: AssuranceAssessment = {
      overallAssurance:
        enforcementCoverage.length > 0 && missingScanners.length === 0
          ? "HARDENED_RUNTIME"
          : coverage && missingScanners.length === 0
            ? "PARTIAL_STATIC"
            : "UNVERIFIED",
      detectionCoverage,
      enforcementCoverage,
      unverifiedCapabilities,
      deduplicatedFindings: dedupMap.size,
      rawFindings: findings.length,
      actionRequiredCount,
      coveragePenaltyApplied
    };

    return {
      score,
      grade,
      totalFindings: findings.length,
      bySeverity,
      byCategory,
      findings,
      coverage,
      assurance,
      timestamp: new Date().toISOString()
    };
  }

  private static computeGrade(score: number, counts: Record<Severity, number>): "A+" | "A" | "B" | "C" | "D" | "F" {
    if (counts.CRITICAL > 0) return "F";
    if (counts.HIGH > 1) return "D";
    if (counts.HIGH === 1) return "C";
    if (score >= 97) return "A+";
    if (score >= 90) return "A";
    if (score >= 80) return "B";
    if (score >= 70) return "C";
    if (score >= 60) return "D";
    return "F";
  }
}
