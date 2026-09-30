import { CveMatch } from "../types";
import { SeverityPill } from "./Common";

// Renders FR-02's "top 3 matching CVEs with confidence scores" result - the
// real, previously-unreachable /vulnerabilities/search response.
export default function SearchMatches({
  query,
  matches,
  onSelect,
}: {
  query: string;
  matches: CveMatch[];
  onSelect: (cveId: string) => void;
}) {
  if (matches.length === 0) {
    return (
      <div className="bg-white border border-gray-200 rounded-lg p-4 text-sm text-gray-500">
        No candidate CVEs matched &quot;{query}&quot;. Try rephrasing with more technical detail
        (affected product, attack type, etc.).
      </div>
    );
  }

  return (
    <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
      <div className="px-4 py-2 font-semibold text-white text-sm bg-brand">
        Top {matches.length} Matches for &quot;{query}&quot;
      </div>
      <ul className="divide-y divide-gray-100">
        {matches.map((m) => (
          <li key={m.cve_id} className="p-4 flex flex-col sm:flex-row sm:items-start gap-3">
            <div className="flex-1">
              <div className="flex flex-wrap items-center gap-2 mb-1">
                <span className="font-semibold text-gray-900">{m.cve_id}</span>
                <SeverityPill severity={m.cvss_severity} />
                <span className="text-xs text-gray-400">
                  Confidence: {(m.confidence * 100).toFixed(0)}%
                </span>
              </div>
              <p className="text-sm text-gray-600">{m.description}</p>
            </div>
            <button
              type="button"
              onClick={() => onSelect(m.cve_id)}
              className="shrink-0 text-xs bg-brand hover:bg-brand-dark text-white font-semibold rounded-md px-3 py-2"
            >
              View Full Report
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
