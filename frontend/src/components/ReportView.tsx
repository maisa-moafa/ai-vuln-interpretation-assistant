import React from "react";
import { InterpretationReport } from "../types";
import CvssBadge from "./CvssBadge";
import ExportButtons from "./ExportButtons";
import OwaspBadge from "./OwaspBadge";

function Panel({ title, color, children }: { title: string; color: string; children: React.ReactNode }) {
  return (
    <div className="flex-1 min-w-[260px] bg-white border border-gray-200 rounded-lg overflow-hidden">
      <div className={`px-4 py-2 font-semibold text-white text-sm ${color}`}>{title}</div>
      <div className="p-4 text-sm text-gray-700 whitespace-pre-line leading-relaxed">{children}</div>
    </div>
  );
}

export default function ReportView({ report }: { report: InterpretationReport }) {
  return (
    <div className="space-y-6">
      <div className="bg-white border border-gray-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-gray-900">{report.title}</h2>
          {report.technology_stack && (
            <p className="text-sm text-gray-500 mt-1">Technology stack: {report.technology_stack}</p>
          )}
          <p className="text-xs text-gray-400 mt-1">
            Generated {new Date(report.generated_at).toLocaleString()} &middot; {report.ai_provider} (
            {report.ai_model}) &middot; {report.response_time_ms} ms
          </p>
        </div>
        <div className="flex items-center gap-3">
          {report.cvss && <CvssBadge score={report.cvss.base_score} severity={report.cvss.severity} />}
          <ExportButtons reportId={report.id} filename={report.cve_id || report.id} />
        </div>
      </div>

      {report.cvss && (
        <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
          <div className="px-4 py-2 font-semibold text-white text-sm bg-brand">
            CVSS {report.cvss.version} Metric Breakdown &middot; Vector: {report.cvss.vector}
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
              {report.cvss.metrics.map((m) => (
                <tr key={m.code} className="border-t border-gray-100">
                  <td className="px-4 py-2 font-medium text-gray-800 whitespace-nowrap">{m.name}</td>
                  <td className="px-4 py-2 text-gray-600 whitespace-nowrap">{m.value_label}</td>
                  <td className="px-4 py-2 text-gray-600">{m.explanation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex flex-col md:flex-row gap-4">
        <Panel title="Severity Summary" color="bg-blue-800">
          {report.severity_summary}
        </Panel>
        <Panel title="Technical Analysis" color="bg-gray-700">
          {report.technical_analysis}
        </Panel>
        <Panel title="Remediation Guide" color="bg-green-700">
          {report.remediation_guide}
        </Panel>
      </div>

      {report.owasp_mapping && <OwaspBadge mapping={report.owasp_mapping} cwe={report.cwe} />}

      {report.references.length > 0 && (
        <div className="bg-white border border-gray-200 rounded-lg p-4">
          <h3 className="font-semibold text-gray-800 mb-2">References &amp; Official Advisories</h3>
          <ul className="list-disc list-inside space-y-1 text-sm">
            {report.references.map((ref) => (
              <li key={ref.url}>
                {ref.source && <span className="text-gray-500">{ref.source}: </span>}
                <a href={ref.url} target="_blank" rel="noreferrer" className="text-blue-700 hover:underline break-all">
                  {ref.url}
                </a>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
