import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { chromium } from "playwright";
import type { HeaderEvidence, RequestEvidence, ScanContext, StorageEvidence } from "../core/types.js";

function headersToRecord(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]));
}

async function safeText(response: import("playwright").Response): Promise<string | undefined> {
  const contentType = response.headers()["content-type"] ?? "";
  if (!/json|text|javascript|xml|html|form/i.test(contentType)) return undefined;
  try {
    const text = await response.text();
    return text.length > 120_000 ? `${text.slice(0, 120_000)}...[truncated]` : text;
  } catch {
    return undefined;
  }
}

export async function collectDeep(target: string, options: { headless?: boolean } = {}): Promise<ScanContext> {
  const launchOptions = { headless: options.headless ?? false };
  const browser = await chromium.launch(launchOptions).catch(async (primaryError) => {
    try {
      return await chromium.launch({ ...launchOptions, channel: "chrome" });
    } catch {
      try {
        return await chromium.launch({ ...launchOptions, channel: "msedge" });
      } catch {
        const message = primaryError instanceof Error ? primaryError.message : String(primaryError);
        throw new Error(
          `Unable to launch a browser for deep-scan. Install Playwright browsers with "npx playwright install chromium" or make sure Chrome/Edge is installed. Original error: ${message}`
        );
      }
    }
  });
  const page = await browser.newPage();
  const requests = new Map<string, RequestEvidence>();
  const headers: HeaderEvidence[] = [];

  page.on("request", (request) => {
    const key = `${request.method()} ${request.url()} ${Date.now()} ${Math.random()}`;
    (request as unknown as { __frontguardKey?: string }).__frontguardKey = key;
    requests.set(key, {
      url: request.url(),
      method: request.method(),
      requestBody: request.postData() ?? undefined,
      source: "deep-scan"
    });
  });

  page.on("response", (response) => {
    void (async () => {
      const request = response.request();
      const key = (request as unknown as { __frontguardKey?: string }).__frontguardKey;
      const record = key ? requests.get(key) : undefined;
      const responseHeaders = headersToRecord(response.headers());
      headers.push({ url: response.url(), headers: responseHeaders });
      if (record) {
        record.status = response.status();
        record.responseHeaders = responseHeaders;
        record.responseBody = await safeText(response);
      }
    })();
  });

  await page.goto(target, { waitUntil: "domcontentloaded", timeout: 60_000 });

  const rl = createInterface({ input, output });
  await rl.question("Frontguard deep-scan is capturing this browser session. Use the app normally, then press Enter here to stop and analyze. ");
  rl.close();

  await page.waitForTimeout(800);
  const html = await page.content().catch(() => "");
  const storage = await page
    .evaluate(async () => {
      const readStorage = (scope: "localStorage" | "sessionStorage", storage: Storage) => {
        const values: StorageEvidence[] = [];
        for (let index = 0; index < storage.length; index += 1) {
          const key = storage.key(index);
          if (key) values.push({ scope, key, value: storage.getItem(key) ?? "" });
        }
        return values;
      };
      const indexedDbValues: StorageEvidence[] = [];
      try {
        if (indexedDB.databases) {
          const databases = await indexedDB.databases();
          for (const database of databases) {
            if (database.name) indexedDbValues.push({ scope: "indexedDB", key: database.name, value: "IndexedDB database" });
          }
        }
      } catch {
        // Ignore browser-specific IndexedDB enumeration errors.
      }
      const cacheValues: StorageEvidence[] = [];
      try {
        if ("caches" in window) {
          const keys = await caches.keys();
          for (const key of keys) cacheValues.push({ scope: "cache", key, value: "Cache Storage entry" });
        }
      } catch {
        // Ignore cache enumeration errors.
      }
      return [...readStorage("localStorage", localStorage), ...readStorage("sessionStorage", sessionStorage), ...indexedDbValues, ...cacheValues];
    })
    .catch(() => [] as StorageEvidence[]);
  const finalUrl = page.url();
  await browser.close();

  return {
    target,
    mode: "deep-scan",
    generatedAt: new Date().toISOString(),
    assets: [{ path: finalUrl, content: html, kind: "html" }],
    requests: Array.from(requests.values()),
    headers,
    storage
  };
}
