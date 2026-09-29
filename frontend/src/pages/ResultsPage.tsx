import { useEffect, useState } from "react";
import { getHistoryItem } from "../api/history";
import { ErrorAlert, Spinner } from "../components/Common";
import ReportView from "../components/ReportView";
import { useReport } from "../context/ReportContext";
import { Link, useQueryParams } from "../context/RouterContext";
import { ApiError, InterpretationReport } from "../types";

export default function ResultsPage() {
  const { currentReport, setCurrentReport } = useReport();
  const queryParams = useQueryParams();
  const reportId = queryParams.get("id");

  const [fetchedReport, setFetchedReport] = useState<InterpretationReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!reportId) return;
    if (currentReport && currentReport.id === reportId) return;

    setLoading(true);
    setError(null);
    getHistoryItem(reportId)
      .then((report) => {
        setFetchedReport(report);
        setCurrentReport(report);
      })
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load this report."))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reportId]);

  const report = reportId && currentReport?.id === reportId ? currentReport : fetchedReport || currentReport;

  if (loading) {
    return (
      <div className="py-16 flex justify-center">
        <Spinner label="Loading report…" />
      </div>
    );
  }

  if (error) {
    return <ErrorAlert message={error} />;
  }

  if (!report) {
    return (
      <div className="text-center py-16 text-gray-500">
        <p className="mb-3">No report is currently loaded.</p>
        <Link to="/" className="text-brand font-medium hover:underline">
          Run a new vulnerability analysis
        </Link>
      </div>
    );
  }

  return <ReportView report={report} />;
}
