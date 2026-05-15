export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Category =
  | "secrets"
  | "network"
  | "auth"
  | "storage"
  | "headers"
  | "framework"
  | "platform"
  | "cms"
  | "commerce"
  | "baas"
  | "source";

export type Evidence = {
  label: string;
  value: string;
  location?: string;
};

export type Finding = {
  id: string;
  title: string;
  summary: string;
  severity: Severity;
  confidence: Confidence;
  category: Category;
  evidence: Evidence[];
  recommendation: string;
};

export type AssetEvidence = {
  path: string;
  content: string;
  kind: "script" | "html" | "json" | "sourcemap" | "text";
};

export type RequestEvidence = {
  url: string;
  method?: string;
  status?: number;
  requestBody?: string;
  responseBody?: string;
  responseHeaders?: Record<string, string>;
  source: "url" | "har" | "deep-scan";
};

export type HeaderEvidence = {
  url: string;
  headers: Record<string, string>;
};

export type StorageEvidence = {
  scope: "localStorage" | "sessionStorage" | "indexedDB" | "cache";
  key: string;
  value: string;
};

export type ScanContext = {
  target: string;
  mode: "directory" | "url" | "har" | "deep-scan";
  generatedAt: string;
  includeThirdParty?: boolean;
  assets: AssetEvidence[];
  requests: RequestEvidence[];
  headers: HeaderEvidence[];
  storage: StorageEvidence[];
};

export type ScanResult = ScanContext & {
  findings: Finding[];
};
