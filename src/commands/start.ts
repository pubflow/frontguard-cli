import fs from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import pc from "picocolors";
import type { ScanResult, Severity } from "../core/types.js";
import { runScan, type OutputOptions } from "./runScan.js";
import { jsonReport, markdownReport, sarifReport, textReport } from "../reporters/format.js";

type ScanModeChoice = "scan" | "deep" | "har" | "report";
type OutputChoice = "text" | "copy" | "markdown-file" | "json-file" | "sarif-file";

const failOnSeverities = ["critical", "high", "medium", "low", "info"] as const;

function cleanInput(value: string): string {
  return value.trim().replace(/^["']|["']$/g, "");
}

async function ask(rl: ReturnType<typeof createInterface>, question: string, defaultValue?: string): Promise<string> {
  const suffix = defaultValue ? pc.dim(` (${defaultValue})`) : "";
  const answer = cleanInput(await rl.question(`${question}${suffix}: `));
  return answer || defaultValue || "";
}

async function choose<T extends string>(
  rl: ReturnType<typeof createInterface>,
  title: string,
  options: Array<{ value: T; label: string; hint: string }>,
  defaultValue: T
): Promise<T> {
  output.write(`\n${pc.bold(title)}\n`);
  options.forEach((option, index) => {
    const marker = option.value === defaultValue ? pc.green(" recommended") : "";
    output.write(`  ${index + 1}. ${option.label}${marker}\n     ${pc.dim(option.hint)}\n`);
  });

  const answer = await ask(rl, "Choose a number", String(options.findIndex((option) => option.value === defaultValue) + 1));
  const index = Number.parseInt(answer, 10) - 1;
  return options[index]?.value ?? defaultValue;
}

async function confirm(rl: ReturnType<typeof createInterface>, question: string, defaultValue = false): Promise<boolean> {
  const defaultLabel = defaultValue ? "Y/n" : "y/N";
  const answer = (await ask(rl, `${question} [${defaultLabel}]`)).toLowerCase();
  if (!answer) return defaultValue;
  return answer === "y" || answer === "yes";
}

function outputOptionsFor(choice: OutputChoice, outputPath: string | undefined): OutputOptions {
  if (choice === "copy") return { copy: true };
  if (choice === "markdown-file") return { markdown: true, output: outputPath };
  if (choice === "json-file") return { json: true, output: outputPath };
  if (choice === "sarif-file") return { sarif: true, output: outputPath };
  return {};
}

async function chooseOutput(rl: ReturnType<typeof createInterface>): Promise<{ choice: OutputChoice; outputPath?: string }> {
  const choice = await choose<OutputChoice>(
    rl,
    "How should Frontguard show the report?",
    [
      { value: "copy", label: "Copy-friendly Markdown", hint: "Best for issues, PRs, Slack, docs, and AI-assisted fixes." },
      { value: "text", label: "Readable terminal summary", hint: "Compact output directly in the terminal." },
      { value: "markdown-file", label: "Markdown file", hint: "Write a full report to a .md file." },
      { value: "json-file", label: "JSON file", hint: "Use for automation or later conversion." },
      { value: "sarif-file", label: "SARIF file", hint: "Use for code scanning and security dashboards." }
    ],
    "copy"
  );

  if (choice === "markdown-file") return { choice, outputPath: await ask(rl, "Markdown output file", "frontguard-report.md") };
  if (choice === "json-file") return { choice, outputPath: await ask(rl, "JSON output file", "frontguard-report.json") };
  if (choice === "sarif-file") return { choice, outputPath: await ask(rl, "SARIF output file", "frontguard-report.sarif") };
  return { choice };
}

async function renderSavedReport(file: string, choice: OutputChoice, outputPath?: string): Promise<void> {
  const raw = await fs.readFile(file, "utf8");
  const result = JSON.parse(raw) as ScanResult;
  const rendered =
    choice === "json-file"
      ? jsonReport(result)
      : choice === "sarif-file"
        ? sarifReport(result)
        : choice === "text"
          ? textReport(result)
          : markdownReport(result);

  if (outputPath) {
    await fs.writeFile(outputPath, rendered, "utf8");
    output.write(`\n${pc.green("Saved report:")} ${outputPath}\n`);
  } else {
    output.write(`${rendered}\n`);
  }
}

export async function startInteractiveScan(): Promise<void> {
  const rl = createInterface({ input, output });

  try {
    output.write(`\n${pc.bold("Frontguard guided scan")}\n`);
    output.write(`${pc.dim("A friendly wizard for builds, URLs, HAR files, and deep browser sessions.")}\n`);
    output.write(`${pc.dim("Frontguard does not replay requests, fuzz endpoints, submit forms, or mutate data by itself.")}\n`);

    const mode = await choose<ScanModeChoice>(
      rl,
      "What do you want to scan?",
      [
        { value: "scan", label: "Normal scan", hint: "Scan a frontend build folder, local directory, localhost app, or public URL." },
        { value: "deep", label: "Deep active scan", hint: "Open a browser, use the app normally, then press Enter to analyze captured traffic." },
        { value: "har", label: "HAR file", hint: "Analyze a DevTools HAR export with requests, responses, headers, and GraphQL traffic." },
        { value: "report", label: "Render saved JSON report", hint: "Convert a previous Frontguard JSON report into Markdown, text, or SARIF." }
      ],
      "scan"
    );

    const { choice: outputChoice, outputPath } = await chooseOutput(rl);

    if (mode === "report") {
      const file = await ask(rl, "Path to saved Frontguard JSON report", "frontguard-report.json");
      output.write(`\n${pc.cyan("Rendering saved report...")}\n`);
      await renderSavedReport(file, outputChoice, outputPath);
      return;
    }

    const target =
      mode === "deep"
        ? await ask(rl, "Paste the localhost/staging URL to open", "http://localhost:3000")
        : mode === "har"
          ? await ask(rl, "Path to your HAR file", "./session.har")
          : await ask(rl, "Paste a folder, build path, URL, or localhost address", "./dist");

    const includeThirdParty =
      mode !== "har" &&
      (await confirm(
        rl,
        "Include third-party scripts/hosts too? First-party focus is usually friendlier",
        false
      ));

    const headless = mode === "deep" ? await confirm(rl, "Run the browser headless?", false) : false;
    const ci = await confirm(rl, "Use CI exit-code behavior?", false);
    const failOn = ci
      ? ((await choose(
          rl,
          "Fail CI on severity",
          failOnSeverities.map((value) => ({
            value,
            label: value,
            hint: `Exit with code 1 when ${value} or higher findings are present.`
          })),
          "high"
        )) as Severity)
      : undefined;

    const options: OutputOptions = {
      ...outputOptionsFor(outputChoice, outputPath),
      includeThirdParty,
      headless,
      ci,
      failOn
    };

    const command =
      mode === "deep"
        ? `frontguard deep-scan ${target}`
        : mode === "har"
          ? `frontguard scan-har ${target}`
          : `frontguard scan ${target}`;

    output.write(`\n${pc.bold("Ready to run")}\n`);
    output.write(`${pc.dim(command)}\n`);
    output.write(`${pc.dim("Tip: the short alias works too:")} ${pc.dim(command.replace("frontguard", "fguard"))}\n`);
    output.write(`\n${pc.cyan("Starting scan...")}\n\n`);

    await runScan(target, mode, options);
  } finally {
    rl.close();
  }
}
