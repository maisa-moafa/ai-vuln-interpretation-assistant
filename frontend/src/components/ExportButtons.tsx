import { useState } from "react";
import { exportReport } from "../api/history";

export default function ExportButtons({ reportId, filename }: { reportId: string; filename: string }) {
  const [busy, setBusy] = useState<"pdf" | "json" | null>(null);

  const handleExport = async (format: "pdf" | "json") => {
    setBusy(format);
    try {
      await exportReport(reportId, format, filename);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="flex gap-2">
      <button
        onClick={() => handleExport("pdf")}
        disabled={busy !== null}
        className="bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white text-sm font-semibold rounded px-3 py-1.5"
      >
        {busy === "pdf" ? "Exporting…" : "PDF"}
      </button>
      <button
        onClick={() => handleExport("json")}
        disabled={busy !== null}
        className="bg-green-700 hover:bg-green-800 disabled:opacity-50 text-white text-sm font-semibold rounded px-3 py-1.5"
      >
        {busy === "json" ? "Exporting…" : "JSON"}
      </button>
    </div>
  );
}
