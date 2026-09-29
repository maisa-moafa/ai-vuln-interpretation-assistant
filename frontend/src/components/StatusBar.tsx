import { useEffect, useState } from "react";
import { getSystemStatus } from "../api/system";
import { SystemStatus } from "../types";

export default function StatusBar() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let active = true;
    getSystemStatus()
      .then((s) => active && setStatus(s))
      .catch(() => active && setError(true));
    return () => {
      active = false;
    };
  }, []);

  if (error) {
    return (
      <div className="rounded-md bg-gray-100 border border-gray-200 px-4 py-2 text-sm text-gray-500">
        System status unavailable.
      </div>
    );
  }

  if (!status) {
    return (
      <div className="rounded-md bg-gray-100 border border-gray-200 px-4 py-2 text-sm text-gray-500">
        Checking NVD connection&hellip;
      </div>
    );
  }

  return (
    <div className="rounded-md bg-gray-100 border border-gray-200 px-4 py-2 text-sm text-gray-600 flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className={`inline-block w-2 h-2 rounded-full ${status.nvd_api_reachable ? "bg-green-500" : "bg-red-500"}`} />
      <span>{status.nvd_api_reachable ? "Connected to NVD API" : "NVD API unreachable"}</span>
      <span className="text-gray-300">|</span>
      <span>
        Database last synced:{" "}
        {status.database_last_sync ? new Date(status.database_last_sync).toLocaleString() : "never"}
      </span>
      <span className="text-gray-300">|</span>
      <span>{status.cached_cve_count.toLocaleString()} CVEs cached</span>
      <span className="text-gray-300">|</span>
      <span>
        AI engine: {status.ai_provider} ({status.ai_model})
      </span>
    </div>
  );
}
