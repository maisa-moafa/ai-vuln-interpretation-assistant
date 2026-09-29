import React, { useEffect, useState } from "react";
import { exportReport, listHistory } from "../api/history";
import { ErrorAlert, SeverityPill, Spinner } from "../components/Common";
import { Link } from "../context/RouterContext";
import { ApiError, HistoryItem } from "../types";

export default function HistoryPage() {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = (p: number, s: string) => {
    setLoading(true);
    setError(null);
    listHistory(p, 10, s || undefined)
      .then((data) => {
        setItems(data.items);
        setPage(data.page);
        setPages(data.pages);
        setTotal(data.total);
      })
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load query history."))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load(1, "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    load(1, search);
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-bold text-gray-900">Query History</h1>
        <form onSubmit={handleSearch} className="flex gap-2">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by CVE ID or query text"
            className="border border-gray-300 rounded-md px-3 py-1.5 text-sm w-64 focus:outline-none focus:ring-2 focus:ring-brand"
          />
          <button type="submit" className="bg-brand text-white text-sm font-medium rounded-md px-3 py-1.5">
            Search
          </button>
        </form>
      </div>

      {error && <ErrorAlert message={error} />}
      {loading && <Spinner label="Loading history…" />}

      {!loading && !error && (
        <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-gray-100 text-gray-600 text-left">
              <tr>
                <th className="px-4 py-2 font-medium">Date</th>
                <th className="px-4 py-2 font-medium">Query</th>
                <th className="px-4 py-2 font-medium">CVE</th>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">OWASP</th>
                <th className="px-4 py-2 font-medium">Depth</th>
                <th className="px-4 py-2 font-medium">Response Time</th>
                <th className="px-4 py-2 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="border-t border-gray-100 hover:bg-gray-50">
                  <td className="px-4 py-2 whitespace-nowrap text-gray-500">
                    {new Date(item.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2 max-w-xs truncate">{item.query_input}</td>
                  <td className="px-4 py-2 font-medium">{item.cve_id || "—"}</td>
                  <td className="px-4 py-2">
                    <SeverityPill severity={item.cvss_severity} />
                  </td>
                  <td className="px-4 py-2 text-gray-500">{item.owasp_category || "—"}</td>
                  <td className="px-4 py-2 capitalize text-gray-500">{item.analysis_depth}</td>
                  <td className="px-4 py-2 text-gray-500">
                    {item.response_time_ms != null ? `${item.response_time_ms} ms` : "—"}
                  </td>
                  <td className="px-4 py-2">
                    <div className="flex gap-3">
                      <Link to={`/results?id=${item.id}`} className="text-brand hover:underline">
                        View
                      </Link>
                      <button
                        className="text-blue-700 hover:underline"
                        onClick={() => exportReport(item.id, "pdf", item.cve_id || item.id)}
                      >
                        PDF
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-gray-400">
                    No queries found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!loading && pages > 1 && (
        <div className="flex items-center justify-between text-sm text-gray-500">
          <span>
            Page {page} of {pages} &middot; {total} total
          </span>
          <div className="flex gap-2">
            <button
              disabled={page <= 1}
              onClick={() => load(page - 1, search)}
              className="px-3 py-1 border border-gray-300 rounded-md disabled:opacity-40"
            >
              Previous
            </button>
            <button
              disabled={page >= pages}
              onClick={() => load(page + 1, search)}
              className="px-3 py-1 border border-gray-300 rounded-md disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
