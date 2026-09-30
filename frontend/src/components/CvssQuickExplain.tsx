import { CvssBreakdown } from "../types";
import CvssBadge from "./CvssBadge";

// Renders Table 8's "CVSS Vector -> CVSS Parser + LLM -> Metric Explanation"
// pipeline directly - the real, previously-unreachable
// /vulnerabilities/cvss/explain response - as an instant, no-LLM-call quick
// view before the user commits to a full AI analysis of the same vector.
export default function CvssQuickExplain({
  breakdown,
  onRunFullAnalysis,
  loading,
}: {
  breakdown: CvssBreakdown;
  onRunFullAnalysis: () => void;
  loading: boolean;
}) {
  return (
    <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
      <div className="px-4 py-2 flex flex-wrap items-center justify-between gap-2 bg-brand">
        <span className="font-semibold text-white text-sm">
          CVSS {breakdown.version} Quick Explain &middot; {breakdown.vector}
        </span>
        <CvssBadge score={breakdown.base_score} severity={breakdown.severity} />
      </div>
      <table className="w-full text-sm">
        <thead className="bg-gray-100 text-gray-600 text-left">
          <tr>
            <th className="px-4 py-2 font-medium">Metric</th>
            <th className="px-4 py-2 font-medium">Value</th>
            <th className="px-4 py-2 font-medium">Meaning</th>
          </tr>
        </thead>
        <tbody>
          {breakdown.metrics.map((m) => (
            <tr key={m.code} className="border-t border-gray-100">
              <td className="px-4 py-2 font-medium text-gray-800 whitespace-nowrap">{m.name}</td>
              <td className="px-4 py-2 text-gray-600 whitespace-nowrap">{m.value_label}</td>
              <td className="px-4 py-2 text-gray-600">{m.explanation}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="p-4 border-t border-gray-100">
        <button
          type="button"
          onClick={onRunFullAnalysis}
          disabled={loading}
          className="text-sm bg-gray-800 hover:bg-gray-900 disabled:opacity-50 text-white font-semibold rounded-md px-4 py-2"
        >
          {loading ? "Generating…" : "Get Full AI Analysis for this Vector"}
        </button>
      </div>
    </div>
  );
}
