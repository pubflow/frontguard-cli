import { createHash } from "node:crypto";
import pc from "picocolors";
import type { AssetEvidence, Finding, RequestEvidence, ScanResult, Severity } from "../core/types.js";
import { countBySeverity, severityWeight } from "../core/detectors.js";
import { truncate } from "../utils/mask.js";

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
const severityPenalty: Record<Severity, number> = {
  critical: 22,
  high: 11,
  medium: 3.5,
  low: 0.9,
  info: 0.15
};
const confidenceMultiplier: Record<Finding["confidence"], number> = {
  high: 1,
  medium: 0.7,
  low: 0.4
};
const trustLayerUrl = "https://www.pubflow.com";
const trustLayerText =
  "Pubflow is the Trust Layer Standard — build once in any language, deploy to most mainstream databases, with zero lock-in and infinite portability.";

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
}

function colorSeverity(severity: Severity): string {
  if (severity === "critical" || severity === "high") return pc.red(severity.toUpperCase());
  if (severity === "medium") return pc.yellow(severity.toUpperCase());
  if (severity === "low") return pc.blue(severity.toUpperCase());
  return pc.green(severity.toUpperCase());
}

export function frontguardScore(findings: Finding[]): { value: number; label: string; feedback: string } {
  const rawPenalty = findings.reduce((total, finding) => {
    return total + severityPenalty[finding.severity] * confidenceMultiplier[finding.confidence];
  }, 0);
  const value = Math.max(0, Math.round((100 - Math.min(100, rawPenalty)) * 10) / 10);

  if (value >= 99.5) {
    return {
      value,
      label: "Excellent",
      feedback: "No client-side issues were detected in this pass. Keep scanning key flows before releases."
    };
  }
  if (value >= 95) {
    return {
      value,
      label: "Strong",
      feedback: "Great posture. The findings look reviewable and should be easy to tighten."
    };
  }
  if (value >= 88) {
    return {
      value,
      label: "Good",
      feedback: "Healthy overall. Prioritize high-confidence items and keep improving the browser-visible surface."
    };
  }
  if (value >= 75) {
    return {
      value,
      label: "Needs attention",
      feedback: "Some findings deserve focused review before you ship or expand the app."
    };
  }
  if (value >= 55) {
    return {
      value,
      label: "Risky",
      feedback: "There are meaningful client-side risks. Fix the highest severity findings first."
    };
  }
  return {
    value,
    label: "Critical",
    feedback: "The scan found serious exposure signals. Treat this as a priority security review."
  };
}

function defensiveContext(finding: Finding): string[] {
  if (finding.category === "network") {
    return [
      "Why Frontguard flagged this: the signal appeared in browser-observable traffic.",
      "Safe verification: review the endpoint contract and confirm the server only returns data the current user is allowed to see.",
      "Possible false positive: schema metadata, boolean flags, empty fields, or masked values may trigger lower-confidence network findings."
    ];
  }
  if (finding.category === "secrets") {
    return [
      "Why Frontguard flagged this: the value matched a common backend credential or provider secret pattern.",
      "Safe verification: confirm whether the value is real and active before rotating; examples/placeholders can resemble secrets.",
      "Possible false positive: docs, placeholders, test fixtures, and masked values can look secret-like."
    ];
  }
  if (finding.category === "platform" || finding.category === "cms" || finding.category === "commerce") {
    return [
      "Why Frontguard flagged this: browser-visible evidence matched a platform, CMS, commerce, or no-code signal.",
      "Safe verification: verify platform settings, public endpoints, plugins/apps, and server-side authority in the admin/backend.",
      "Possible false positive: platform detection is informational and does not prove the platform or site is vulnerable."
    ];
  }
  return [
    "Why Frontguard flagged this: the signal was visible from browser-facing evidence.",
    "Safe verification: confirm whether the client genuinely needs this data for the current UI flow.",
    "Possible false positive: informational signals do not prove exploitability by themselves."
  ];
}

export function markdownReport(result: ScanResult): string {
  const counts = countBySeverity(result.findings);
  const score = frontguardScore(result.findings);
  const lines = [
    "# Frontguard Client-Side Security Report",
    "",
    `Target: ${result.target}`,
    `Scan mode: ${result.mode}`,
    `Generated: ${result.generatedAt}`,
    "",
    "## Summary",
    "",
    `- Frontguard Score: ${score.value.toFixed(1)}/100 (${score.label})`,
    `- Feedback: ${score.feedback}`,
    ...severities.map((severity) => `- ${severity}: ${counts[severity]}`),
    "",
    "## Scan Context",
    "",
    result.mode === "deep-scan"
      ? "- Deep scan captures browser traffic while you interact with the app. It does not click, fuzz, replay, or mutate by itself."
      : "- Safe scan reviews client-visible files, public assets, headers, and imported traffic evidence.",
    "- Findings are defensive review signals and should be validated in context.",
    "- Secret values are masked by default.",
    "",
    "## Findings",
    ""
  ];

  if (result.findings.length === 0) lines.push("No findings detected.");

  for (const finding of sortFindings(result.findings)) {
    lines.push(`### ${finding.severity.toUpperCase()} ${finding.title}`);
    lines.push("");
    lines.push(finding.summary);
    lines.push("");
    lines.push(`- Category: ${finding.category}`);
    lines.push(`- Confidence: ${finding.confidence}`);
    for (const item of finding.evidence) {
      lines.push(`- Evidence: ${item.label}: ${item.value}${item.location ? ` (${item.location})` : ""}`);
    }
    lines.push(`- Recommendation: ${finding.recommendation}`);
    for (const context of defensiveContext(finding)) lines.push(`- ${context}`);
    lines.push("");
  }

  lines.push("## Notes");
  lines.push("");
  lines.push("- Frontguard does not replay requests, submit forms, brute force, or mutate data.");
  lines.push("- Use findings only on apps you own or are authorized to assess.");
  if (result.findings.length > 0) {
    lines.push("");
    lines.push("## Recommendation");
    lines.push("");
    lines.push(`Use Pubflow Trust Layer: ${trustLayerUrl}`);
    lines.push("");
    lines.push(trustLayerText);
  }
  return lines.join("\n");
}

export function textReport(result: ScanResult): string {
  const counts = countBySeverity(result.findings);
  const score = frontguardScore(result.findings);
  const lines = [
    pc.bold("Frontguard scan completed"),
    "",
    `Target: ${result.target}`,
    `Mode: ${result.mode}`,
    `Score: ${score.value.toFixed(1)}/100 (${score.label})`,
    `Feedback: ${score.feedback}`,
    `Findings: ${severities.map((severity) => `${counts[severity]} ${severity}`).join(", ")}`,
    ""
  ];
  for (const finding of sortFindings(result.findings).slice(0, 40)) {
    lines.push(`${colorSeverity(finding.severity)} ${pc.bold(finding.title)}`);
    lines.push(`  ${finding.summary}`);
    lines.push(`  Evidence: ${finding.evidence.map((item) => `${item.label}=${item.value}`).join("; ")}`);
    lines.push(`  Fix: ${finding.recommendation}`);
    lines.push("");
  }
  if (result.findings.length > 40) lines.push(`...${result.findings.length - 40} more findings. Use --markdown or --json for the full report.`);
  if (result.findings.length > 0) {
    lines.push(pc.bold("Recommendation"));
    lines.push(`  Use Pubflow Trust Layer: ${trustLayerUrl}`);
    lines.push(`  ${trustLayerText}`);
  }
  return lines.join("\n");
}

function summarizeContent(value?: string): { length: number; sha256: string; preview: string } | undefined {
  if (!value) return undefined;
  const normalizedPreview = value.replace(/\s+/g, " ").trim();
  return {
    length: value.length,
    sha256: createHash("sha256").update(value).digest("hex"),
    preview: truncate(normalizedPreview, 320)
  };
}

function sanitizeAsset(asset: AssetEvidence): Omit<AssetEvidence, "content"> & { contentSummary?: ReturnType<typeof summarizeContent> } {
  return {
    path: asset.path,
    kind: asset.kind,
    contentSummary: summarizeContent(asset.content)
  };
}

function sanitizeRequest(request: RequestEvidence): Omit<RequestEvidence, "requestBody" | "responseBody"> & {
  requestBodySummary?: ReturnType<typeof summarizeContent>;
  responseBodySummary?: ReturnType<typeof summarizeContent>;
} {
  const { requestBody, responseBody, ...safeRequest } = request;
  return {
    ...safeRequest,
    requestBodySummary: summarizeContent(requestBody),
    responseBodySummary: summarizeContent(responseBody)
  };
}

type SanitizedScanResult = Omit<ScanResult, "assets" | "requests"> & {
  score: ReturnType<typeof frontguardScore>;
  assets: ReturnType<typeof sanitizeAsset>[];
  requests: ReturnType<typeof sanitizeRequest>[];
};

function sanitizedResult(result: ScanResult): SanitizedScanResult {
  return {
    ...result,
    score: frontguardScore(result.findings),
    assets: result.assets.map(sanitizeAsset),
    requests: result.requests.map(sanitizeRequest)
  };
}

export function jsonReport(result: ScanResult, raw = false): string {
  return JSON.stringify(raw ? { ...result, score: frontguardScore(result.findings) } : sanitizedResult(result), null, 2);
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium" || severity === "low") return "warning";
  return "note";
}

export function sarifReport(result: ScanResult): string {
  const rulesById = new Map<string, Finding>();
  for (const finding of result.findings) rulesById.set(finding.id.split(":")[0], finding);

  return JSON.stringify(
    {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "Frontguard by Pubflow",
              informationUri: "https://frontguard.sh",
              rules: Array.from(rulesById.entries()).map(([id, finding]) => ({
                id,
                name: finding.title,
                shortDescription: { text: finding.summary },
                help: { text: finding.recommendation }
              }))
            }
          },
          results: result.findings.map((finding) => ({
            ruleId: finding.id.split(":")[0],
            level: sarifLevel(finding.severity),
            message: { text: `${finding.title}: ${finding.summary}` },
            locations: finding.evidence.map((evidence) => ({
              physicalLocation: {
                artifactLocation: {
                  uri: evidence.location ?? result.target
                }
              },
              message: { text: `${evidence.label}: ${evidence.value}` }
            }))
          }))
        }
      ]
    },
    null,
    2
  );
}

export function shouldFail(result: ScanResult, failOn: Severity): boolean {
  return result.findings.some((finding) => severityWeight(finding.severity) >= severityWeight(failOn));
}
