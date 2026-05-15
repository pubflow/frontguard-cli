import type { AssetEvidence, HeaderEvidence, ScanContext } from "../core/types.js";

function headersToRecord(headers: Headers): Record<string, string> {
  const values: Record<string, string> = {};
  headers.forEach((value, key) => {
    values[key.toLowerCase()] = value;
  });
  return values;
}

function scriptUrls(html: string, baseUrl: string): string[] {
  const urls: string[] = [];
  for (const match of html.matchAll(/<script[^>]+src=["']([^"']+)["'][^>]*>/gi)) {
    try {
      urls.push(new URL(match[1], baseUrl).toString());
    } catch {
      // Ignore invalid script URLs.
    }
  }
  return Array.from(new Set(urls));
}

export async function collectUrl(target: string): Promise<ScanContext> {
  const response = await fetch(target, { redirect: "follow" });
  const html = await response.text();
  const finalUrl = response.url || target;
  const headers: HeaderEvidence[] = [{ url: finalUrl, headers: headersToRecord(response.headers) }];
  const assets: AssetEvidence[] = [{ path: finalUrl, content: html, kind: "html" }];

  for (const scriptUrl of scriptUrls(html, finalUrl).slice(0, 80)) {
    try {
      const scriptResponse = await fetch(scriptUrl, { redirect: "follow" });
      const contentType = scriptResponse.headers.get("content-type") ?? "";
      headers.push({ url: scriptUrl, headers: headersToRecord(scriptResponse.headers) });
      if (/javascript|text|json/i.test(contentType) || /\.(m?js|json)(\?|$)/.test(scriptUrl)) {
        const content = await scriptResponse.text();
        assets.push({ path: scriptUrl, content, kind: scriptUrl.includes(".map") ? "sourcemap" : "script" });
      }
    } catch {
      // URL scans stay best-effort and non-invasive.
    }
  }

  return {
    target,
    mode: "url",
    generatedAt: new Date().toISOString(),
    assets,
    requests: [],
    headers,
    storage: []
  };
}
