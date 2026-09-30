// Mirrors the backend's classification heuristics in
// backend/app/services/cvss.py (looks_like_cve_id / looks_like_cvss_vector)
// and backend/app/services/report_generator.py (classify_query), so the
// frontend can decide WHICH endpoint to call before submitting - this is
// what actually wires FR-02 (NL search) and the direct CVSS-vector explain
// path (Table 8, input type 3) into the UI, instead of sending every query
// straight to /analyze regardless of shape.

export type QueryKind = "cve_id" | "cvss_vector" | "nl_query";

const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const CVSS_BARE_RE = /^AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]/;

export function classifyQuery(text: string): QueryKind {
  const trimmed = text.trim().toUpperCase();
  if (CVE_ID_RE.test(trimmed)) return "cve_id";
  if (trimmed.startsWith("CVSS:") || CVSS_BARE_RE.test(trimmed)) return "cvss_vector";
  return "nl_query";
}
