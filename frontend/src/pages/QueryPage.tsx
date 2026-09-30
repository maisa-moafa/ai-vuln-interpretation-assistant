import React, { useEffect, useState } from "react";
import { analyzeVulnerability, explainCvssVector, searchVulnerabilities } from "../api/vulnerabilities";
import { getQuickExamples } from "../api/vulnerabilities";
import { ErrorAlert } from "../components/Common";
import CvssQuickExplain from "../components/CvssQuickExplain";
import OwaspExplorer from "../components/OwaspExplorer";
import SearchMatches from "../components/SearchMatches";
import StatusBar from "../components/StatusBar";
import { useReport } from "../context/ReportContext";
import { useRouter } from "../context/RouterContext";
import { classifyQuery } from "../utils/queryClassifier";
import { AnalysisDepth, ApiError, CvssBreakdown, QuickExample, SearchResponse } from "../types";

const DEPTH_OPTIONS: { value: AnalysisDepth; label: string }[] = [
  { value: "summary", label: "Summary Only" },
  { value: "full", label: "Full Analysis" },
  { value: "remediation", label: "Remediation Focus" },
];

export default function QueryPage() {
  const { setCurrentReport } = useReport();
  const { navigate } = useRouter();

  const [query, setQuery] = useState("");
  const [techStack, setTechStack] = useState("");
  const [depth, setDepth] = useState<AnalysisDepth>("full");
  const [includeOwasp, setIncludeOwasp] = useState(true);
  const [examples, setExamples] = useState<QuickExample[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // FR-02 (NL query -> top-N candidate matches) and the direct CVSS-vector
  // quick-explain path (Table 8) render into these instead of always
  // funneling every query type through the full /analyze pipeline.
  const [searchResults, setSearchResults] = useState<SearchResponse | null>(null);
  const [cvssQuick, setCvssQuick] = useState<CvssBreakdown | null>(null);
  const [lastQuery, setLastQuery] = useState("");

  useEffect(() => {
    getQuickExamples()
      .then(setExamples)
      .catch(() => setExamples([]));
  }, []);

  const runAnalysis = async (q: string) => {
    setError(null);
    setSearchResults(null);
    setCvssQuick(null);
    setSubmitting(true);
    try {
      const report = await analyzeVulnerability({
        query: q,
        technology_stack: techStack.trim() || undefined,
        analysis_depth: depth,
        include_owasp_mapping: includeOwasp,
      });
      setCurrentReport(report);
      navigate("/results");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong while analyzing this vulnerability.");
    } finally {
      setSubmitting(false);
    }
  };

  const runSearch = async (q: string) => {
    setError(null);
    setCvssQuick(null);
    setSearchResults(null);
    setSubmitting(true);
    try {
      const results = await searchVulnerabilities(q, 3);
      setSearchResults(results);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong while searching for matching CVEs.");
    } finally {
      setSubmitting(false);
    }
  };

  const runCvssQuickExplain = async (q: string) => {
    setError(null);
    setSearchResults(null);
    setCvssQuick(null);
    setSubmitting(true);
    try {
      const breakdown = await explainCvssVector(q);
      setCvssQuick(breakdown);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong while parsing this CVSS vector.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.trim();
    if (q.length < 3) {
      setError("Please enter a CVE ID, a vulnerability description, or a CVSS vector.");
      return;
    }
    setLastQuery(q);
    const kind = classifyQuery(q);
    if (kind === "cve_id") {
      runAnalysis(q);
    } else if (kind === "cvss_vector") {
      runCvssQuickExplain(q);
    } else {
      runSearch(q);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h1 className="text-lg font-bold text-gray-900 mb-4 text-center">Vulnerability Lookup</h1>

        {error && (
          <div className="mb-4">
            <ErrorAlert message={error} />
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              CVE Identifier or Vulnerability Description
            </label>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder='e.g. CVE-2024-1234 or "SQL injection in Apache login form"'
              className="w-full border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand"
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Technology Stack <span className="text-gray-400 font-normal">(optional — for targeted remediation)</span>
            </label>
            <input
              value={techStack}
              onChange={(e) => setTechStack(e.target.value)}
              placeholder="e.g. Apache HTTP Server 2.4.51 on Ubuntu 22.04 / Python 3.11"
              className="w-full border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand"
            />
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <div>
              <span className="block text-sm font-medium text-gray-700 mb-1">Analysis Depth</span>
              <div className="flex gap-4">
                {DEPTH_OPTIONS.map((opt) => (
                  <label key={opt.value} className="flex items-center gap-1.5 text-sm text-gray-700">
                    <input
                      type="radio"
                      name="depth"
                      value={opt.value}
                      checked={depth === opt.value}
                      onChange={() => setDepth(opt.value)}
                    />
                    {opt.label}
                  </label>
                ))}
              </div>
            </div>

            <label className="flex items-center gap-1.5 text-sm text-gray-700 mt-5">
              <input type="checkbox" checked={includeOwasp} onChange={(e) => setIncludeOwasp(e.target.checked)} />
              Include OWASP Mapping
            </label>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full bg-brand hover:bg-brand-dark disabled:opacity-50 text-white font-semibold rounded-md py-2.5 text-sm"
          >
            {submitting ? "Analyzing…" : "Analyze Vulnerability"}
          </button>
        </form>

        <div className="mt-5">
          <StatusBar />
        </div>

        {examples.length > 0 && (
          <div className="mt-4">
            <p className="text-xs font-medium text-gray-500 mb-2">Quick Examples:</p>
            <div className="flex flex-wrap gap-2">
              {examples.map((ex) => (
                <button
                  key={ex.cve_id}
                  type="button"
                  onClick={() => {
                    setQuery(ex.cve_id);
                    runAnalysis(ex.cve_id);
                  }}
                  disabled={submitting}
                  className="text-xs bg-gray-100 hover:bg-gray-200 text-gray-700 rounded-full px-3 py-1.5 disabled:opacity-50"
                >
                  {ex.cve_id} ({ex.label})
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {searchResults && !submitting && (
        <SearchMatches query={lastQuery} matches={searchResults.matches} onSelect={(cveId) => runAnalysis(cveId)} />
      )}

      {cvssQuick && !submitting && (
        <CvssQuickExplain breakdown={cvssQuick} onRunFullAnalysis={() => runAnalysis(lastQuery)} loading={submitting} />
      )}

      <OwaspExplorer />
    </div>
  );
}
