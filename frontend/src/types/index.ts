// Types mirror the backend Pydantic schemas in backend/app/schemas/*.py

export type Role = "admin" | "analyst" | "viewer";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  user: User;
}

export type AnalysisDepth = "summary" | "full" | "remediation";
export type QueryType = "cve_id" | "nl_query" | "cvss_vector";

export interface CvssMetricExplanation {
  code: string;
  name: string;
  value: string;
  value_label: string;
  explanation: string;
}

export interface CvssBreakdown {
  version: string;
  vector: string;
  base_score: number;
  severity: string;
  metrics: CvssMetricExplanation[];
  exploitability_subscore?: number | null;
  impact_subscore?: number | null;
}

export interface OwaspMapping {
  category_id: string;
  category_name: string;
  year: number;
  explanation: string;
}

export interface OwaspCategoryOption {
  category_id: string;
  category_name: string;
}

export interface CweInfo {
  cwe_id: string;
  name?: string | null;
}

export interface ReferenceLink {
  url: string;
  source?: string | null;
  tags: string[];
}

export interface InterpretationReport {
  id: string;
  cve_id?: string | null;
  title: string;
  query_type: QueryType;
  technology_stack?: string | null;
  analysis_depth: AnalysisDepth;
  cvss?: CvssBreakdown | null;
  severity_summary: string;
  technical_analysis: string;
  remediation_guide: string;
  owasp_mapping?: OwaspMapping | null;
  cwe?: CweInfo | null;
  references: ReferenceLink[];
  ai_provider: string;
  ai_model: string;
  response_time_ms: number;
  generated_at: string;
  raw_nvd_metadata?: Record<string, unknown> | null;
}

export interface CveMatch {
  cve_id: string;
  description: string;
  cvss_base_score?: number | null;
  cvss_severity?: string | null;
  confidence: number;
  published_date?: string | null;
}

export interface SearchResponse {
  query: string;
  matches: CveMatch[];
}

export interface HistoryItem {
  id: string;
  query_type: QueryType;
  query_input: string;
  cve_id?: string | null;
  cvss_base_score?: number | null;
  cvss_severity?: string | null;
  owasp_category?: string | null;
  analysis_depth: AnalysisDepth;
  response_time_ms?: number | null;
  created_at: string;
}

export interface PaginatedHistory {
  items: HistoryItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface SystemStatus {
  nvd_api_reachable: boolean;
  nvd_api_base_url: string;
  database_last_sync?: string | null;
  cached_cve_count: number;
  ai_provider: string;
  ai_model: string;
  cache_backend: string;
}

export interface QuickExample {
  cve_id: string;
  label: string;
}

export interface AuditLogItem {
  id: string;
  user_id?: string | null;
  user_email?: string | null;
  action: string;
  resource?: string | null;
  method?: string | null;
  path?: string | null;
  status_code?: number | null;
  ip_address?: string | null;
  detail: Record<string, unknown>;
  duration_ms?: number | null;
  created_at: string;
}

export interface PaginatedAuditLogs {
  items: AuditLogItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}
