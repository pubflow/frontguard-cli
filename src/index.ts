#!/usr/bin/env node
import fs from "node:fs/promises";
import { Command } from "commander";
import pc from "picocolors";
import { runScan } from "./commands/runScan.js";
import { startInteractiveScan } from "./commands/start.js";
import { jsonReport, markdownReport, sarifReport, textReport } from "./reporters/format.js";
import type { ScanResult } from "./core/types.js";
import type { Severity } from "./core/types.js";

const program = new Command();

const severities = ["critical", "high", "medium", "low", "info"] as const;
function severity(value: string): Severity {
  if (!severities.includes(value as Severity)) throw new Error(`Invalid severity: ${value}`);
  return value as Severity;
}

function addOutputOptions(command: Command): Command {
  return command
    .option("--json", "print JSON report")
    .option("--markdown", "print Markdown report")
    .option("--sarif", "print SARIF report")
    .option("--copy", "print full copy-friendly Markdown report")
    .option("--output <file>", "write report to a file")
    .option("--raw", "include full captured asset and body contents in JSON reports")
    .option("--include-third-party", "include third-party scripts, requests, and headers in detector analysis")
    .option("--ci", "enable CI exit-code behavior")
    .option("--fail-on <severity>", "fail CI on severity or above", severity, "high");
}

program
  .name("frontguard")
  .alias("fguard")
  .description("Frontguard by Pubflow CLI for client-side security audits.")
  .version("0.1.0");

program
  .command("start")
  .alias("wizard")
  .description("start a friendly guided scan wizard")
  .action(() => startInteractiveScan().catch(handleError));

addOutputOptions(program.command("scan <target>").description("scan a directory, frontend build, URL, or localhost app"))
  .action((target, options) => runScan(target, "scan", options).catch(handleError));

addOutputOptions(program.command("scan-har <file>").description("scan a HAR file exported from DevTools"))
  .action((file, options) => runScan(file, "har", options).catch(handleError));

addOutputOptions(program.command("deep-scan <url>").description("open a browser, capture traffic while you interact, then press Enter to analyze"))
  .option("--headless", "run browser headless")
  .action((url, options) => runScan(url, "deep", options).catch(handleError));

const rules = program.command("rules").description("inspect detector rules");
rules.command("list").description("list detector categories").action(() => {
  process.stdout.write([
    "Frontguard detector categories:",
    "- secrets: provider keys, private keys, database URLs, service-role style tokens",
    "- baas/auth config: Supabase, Firebase, Auth0, Cognito, Appwrite, Sanity, Contentful",
    "- public env: VITE_*, NEXT_PUBLIC_*, NUXT_PUBLIC_*, PUBLIC_*, REACT_APP_*, GATSBY_*, EXPO_PUBLIC_*",
    "- source: sourcemaps and source disclosure",
    "- network: query leaks, sensitive response fields, GraphQL, client-controlled fields",
    "- headers: CSP, HSTS, CORS, nosniff",
    "- platform/CMS/commerce: WordPress, WooCommerce, Shopify, Webflow, Drupal, Joomla, Squarespace, Wix, Framer, Bubble, Ghost, Magento, PrestaShop, OpenCart, Replit, internal-tool signals, and broad third-party script surface"
  ].join("\n") + "\n");
});

program
  .command("report <file>")
  .description("render a saved Frontguard JSON report")
  .option("--json", "print JSON")
  .option("--markdown", "print Markdown")
  .option("--sarif", "print SARIF")
  .option("--output <file>", "write report to a file")
  .action(async (file, options) => {
    try {
      const raw = await fs.readFile(file, "utf8");
      const result = JSON.parse(raw) as ScanResult;
      const output = options.json
        ? jsonReport(result)
        : options.sarif
          ? sarifReport(result)
          : options.markdown
            ? markdownReport(result)
            : textReport(result);
      if (options.output) await fs.writeFile(options.output, output, "utf8");
      else process.stdout.write(`${output}\n`);
    } catch (error) {
      handleError(error);
    }
  });

program.command("init").description("create frontguard.config.json").action(async () => {
  const config = {
    ignore: ["**/node_modules/**", "**/.git/**"],
    failOn: "high",
    maskSecrets: true,
    report: { format: "markdown", output: "frontguard-report.md" }
  };
  await fs.writeFile("frontguard.config.json", JSON.stringify(config, null, 2), "utf8");
  process.stdout.write("Created frontguard.config.json\n");
});

program.parseAsync();

function handleError(error: unknown): void {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${pc.red("Frontguard error:")} ${message}\n`);
  process.exitCode = 2;
}
