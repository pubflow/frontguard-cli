import fs from "node:fs/promises";
import path from "node:path";
import type { ScanContext, ScanResult, Severity } from "../core/types.js";
import { analyze } from "../core/detectors.js";
import { collectDirectory } from "../collectors/directory.js";
import { collectUrl } from "../collectors/url.js";
import { collectHar } from "../collectors/har.js";
import { collectDeep } from "../collectors/deep.js";
import { jsonReport, markdownReport, sarifReport, shouldFail, textReport } from "../reporters/format.js";

export type OutputOptions = {
  json?: boolean;
  markdown?: boolean;
  sarif?: boolean;
  copy?: boolean;
  output?: string;
  ci?: boolean;
  failOn?: Severity;
  headless?: boolean;
  raw?: boolean;
  includeThirdParty?: boolean;
};

function isUrl(target: string): boolean {
  return /^https?:\/\//i.test(target);
}

async function collect(target: string, mode: "scan" | "har" | "deep", options: OutputOptions): Promise<ScanContext> {
  if (mode === "har") return collectHar(target);
  if (mode === "deep") return collectDeep(target, { headless: options.headless });
  if (isUrl(target)) return collectUrl(target);
  const stat = await fs.stat(target);
  if (stat.isDirectory()) return collectDirectory(target);
  if (target.endsWith(".har")) return collectHar(target);
  return collectDirectory(path.dirname(target));
}

export async function runScan(target: string, mode: "scan" | "har" | "deep", options: OutputOptions): Promise<void> {
  const context = await collect(target, mode, options);
  context.includeThirdParty = options.includeThirdParty ?? false;
  const result: ScanResult = { ...context, findings: analyze(context) };

  const output = options.json
    ? jsonReport(result, options.raw)
    : options.sarif
      ? sarifReport(result)
    : options.markdown || options.copy
      ? markdownReport(result)
      : textReport(result);

  if (options.output) {
    await fs.writeFile(options.output, output, "utf8");
  } else {
    process.stdout.write(`${output}\n`);
  }

  if (options.ci && options.failOn && shouldFail(result, options.failOn)) {
    process.exitCode = 1;
  }
}
