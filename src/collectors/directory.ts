import fs from "node:fs/promises";
import path from "node:path";
import fg from "fast-glob";
import type { AssetEvidence, ScanContext } from "../core/types.js";

const supportedExtensions = new Set([".js", ".mjs", ".cjs", ".map", ".html", ".json", ".txt"]);

function classify(filePath: string): AssetEvidence["kind"] {
  if (filePath.endsWith(".map")) return "sourcemap";
  if (filePath.endsWith(".html")) return "html";
  if (filePath.endsWith(".json")) return "json";
  if (/\.[mc]?js$/.test(filePath)) return "script";
  return "text";
}

export async function collectDirectory(target: string): Promise<ScanContext> {
  const root = path.resolve(target);
  const files = await fg(["**/*"], {
    cwd: root,
    onlyFiles: true,
    absolute: true,
    dot: false,
    ignore: ["**/node_modules/**", "**/.git/**", "**/dist/**/*.wasm"]
  });

  const assets: AssetEvidence[] = [];
  for (const file of files) {
    const ext = path.extname(file);
    if (!supportedExtensions.has(ext)) continue;
    const stat = await fs.stat(file);
    if (stat.size > 2_500_000) continue;
    const content = await fs.readFile(file, "utf8").catch(() => "");
    assets.push({ path: path.relative(root, file), content, kind: classify(file) });
  }

  return {
    target: root,
    mode: "directory",
    generatedAt: new Date().toISOString(),
    assets,
    requests: [],
    headers: [],
    storage: []
  };
}
