import fs from "node:fs/promises";
import type { HeaderEvidence, RequestEvidence, ScanContext } from "../core/types.js";

type HarHeader = { name: string; value: string };
type HarEntry = {
  request: { method: string; url: string; headers?: HarHeader[]; postData?: { text?: string; params?: Array<{ name: string; value?: string }> } };
  response: { status: number; headers?: HarHeader[]; content?: { text?: string; encoding?: string; mimeType?: string } };
};

function headers(headers?: HarHeader[]): Record<string, string> {
  return (headers ?? []).reduce<Record<string, string>>((values, header) => {
    values[header.name.toLowerCase()] = header.value;
    return values;
  }, {});
}

function postData(entry: HarEntry): string | undefined {
  if (entry.request.postData?.text) return entry.request.postData.text;
  if (entry.request.postData?.params?.length) {
    return new URLSearchParams(entry.request.postData.params.map((param) => [param.name, param.value ?? ""])).toString();
  }
  return undefined;
}

function responseBody(entry: HarEntry): string | undefined {
  const text = entry.response.content?.text;
  if (!text) return undefined;
  if (entry.response.content?.encoding === "base64") {
    return Buffer.from(text, "base64").toString("utf8");
  }
  return text;
}

export async function collectHar(file: string): Promise<ScanContext> {
  const raw = await fs.readFile(file, "utf8");
  const har = JSON.parse(raw) as { log?: { entries?: HarEntry[] } };
  const entries = har.log?.entries ?? [];
  const requests: RequestEvidence[] = entries.map((entry) => ({
    url: entry.request.url,
    method: entry.request.method,
    requestBody: postData(entry),
    status: entry.response.status,
    responseBody: responseBody(entry),
    responseHeaders: headers(entry.response.headers),
    source: "har"
  }));
  const headerEvidence: HeaderEvidence[] = entries.map((entry) => ({ url: entry.request.url, headers: headers(entry.response.headers) }));

  return {
    target: file,
    mode: "har",
    generatedAt: new Date().toISOString(),
    assets: [],
    requests,
    headers: headerEvidence,
    storage: []
  };
}
