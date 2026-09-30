import {
  AnalysisDepth,
  CvssBreakdown,
  InterpretationReport,
  OwaspCategoryOption,
  OwaspMapping,
  QuickExample,
  SearchResponse,
} from "../types";
import { apiRequest } from "./client";

export interface AnalyzeParams {
  query: string;
  technology_stack?: string;
  analysis_depth: AnalysisDepth;
  include_owasp_mapping: boolean;
}

export function analyzeVulnerability(params: AnalyzeParams) {
  return apiRequest<InterpretationReport>("/vulnerabilities/analyze", {
    method: "POST",
    body: params,
  });
}

export function searchVulnerabilities(query: string, limit = 3) {
  return apiRequest<SearchResponse>("/vulnerabilities/search", {
    method: "POST",
    body: { query, limit },
  });
}

export function explainCvssVector(cvss_vector: string) {
  return apiRequest<CvssBreakdown>("/vulnerabilities/cvss/explain", {
    method: "POST",
    body: { cvss_vector },
  });
}

export function getQuickExamples() {
  return apiRequest<QuickExample[]>("/vulnerabilities/quick-examples");
}

export function getOwaspCategories() {
  return apiRequest<OwaspCategoryOption[]>("/vulnerabilities/owasp/categories");
}

export function explainOwaspCategory(category_id: string) {
  return apiRequest<OwaspMapping>("/vulnerabilities/owasp/explain", {
    method: "POST",
    body: { category_id },
  });
}
