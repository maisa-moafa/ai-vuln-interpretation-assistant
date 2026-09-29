import { useEffect, useState } from "react";
import * as adminApi from "../api/admin";
import { ErrorAlert, Spinner } from "../components/Common";
import { ApiError, AuditLogItem, PaginatedAuditLogs, Role, User } from "../types";

function UsersTab() {
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    adminApi
      .listUsers()
      .then(setUsers)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load users."))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const handleRoleChange = async (userId: string, role: Role) => {
    try {
      await adminApi.updateUserRole(userId, role);
      load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update role.");
    }
  };

  const handleDeactivate = async (userId: string) => {
    try {
      await adminApi.deactivateUser(userId);
      load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not deactivate user.");
    }
  };

  if (loading) return <Spinner label="Loading users…" />;

  return (
    <div className="space-y-3">
      {error && <ErrorAlert message={error} />}
      <table className="w-full text-sm bg-white border border-gray-200 rounded-lg overflow-hidden">
        <thead className="bg-gray-100 text-gray-600 text-left">
          <tr>
            <th className="px-4 py-2 font-medium">Name</th>
            <th className="px-4 py-2 font-medium">Email</th>
            <th className="px-4 py-2 font-medium">Role</th>
            <th className="px-4 py-2 font-medium">Status</th>
            <th className="px-4 py-2 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id} className="border-t border-gray-100">
              <td className="px-4 py-2">{u.full_name}</td>
              <td className="px-4 py-2 text-gray-500">{u.email}</td>
              <td className="px-4 py-2">
                <select
                  value={u.role}
                  onChange={(e) => handleRoleChange(u.id, e.target.value as Role)}
                  className="border border-gray-300 rounded px-2 py-1 text-sm"
                >
                  <option value="admin">Admin</option>
                  <option value="analyst">Analyst</option>
                  <option value="viewer">Viewer</option>
                </select>
              </td>
              <td className="px-4 py-2">
                {u.is_active ? (
                  <span className="text-green-700 text-xs font-semibold">Active</span>
                ) : (
                  <span className="text-red-600 text-xs font-semibold">Deactivated</span>
                )}
              </td>
              <td className="px-4 py-2">
                {u.is_active && (
                  <button className="text-red-600 hover:underline text-xs" onClick={() => handleDeactivate(u.id)}>
                    Deactivate
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AuditLogTab() {
  const [data, setData] = useState<PaginatedAuditLogs | null>(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    adminApi
      .listAuditLogs(page, 20)
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load audit logs."))
      .finally(() => setLoading(false));
  }, [page]);

  if (loading) return <Spinner label="Loading audit logs…" />;
  if (error) return <ErrorAlert message={error} />;
  if (!data) return null;

  return (
    <div className="space-y-3">
      <table className="w-full text-sm bg-white border border-gray-200 rounded-lg overflow-hidden">
        <thead className="bg-gray-100 text-gray-600 text-left">
          <tr>
            <th className="px-4 py-2 font-medium">Time</th>
            <th className="px-4 py-2 font-medium">User</th>
            <th className="px-4 py-2 font-medium">Action</th>
            <th className="px-4 py-2 font-medium">Resource</th>
            <th className="px-4 py-2 font-medium">Status</th>
            <th className="px-4 py-2 font-medium">Duration</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((log: AuditLogItem) => (
            <tr key={log.id} className="border-t border-gray-100">
              <td className="px-4 py-2 whitespace-nowrap text-gray-500">
                {new Date(log.created_at).toLocaleString()}
              </td>
              <td className="px-4 py-2">{log.user_email || "—"}</td>
              <td className="px-4 py-2 font-mono text-xs">{log.action}</td>
              <td className="px-4 py-2 text-gray-500 max-w-xs truncate">{log.resource || "—"}</td>
              <td className="px-4 py-2">{log.status_code ?? "—"}</td>
              <td className="px-4 py-2 text-gray-500">{log.duration_ms != null ? `${log.duration_ms} ms` : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex items-center justify-between text-sm text-gray-500">
        <span>
          Page {data.page} of {data.pages} &middot; {data.total} total events
        </span>
        <div className="flex gap-2">
          <button
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="px-3 py-1 border border-gray-300 rounded-md disabled:opacity-40"
          >
            Previous
          </button>
          <button
            disabled={page >= data.pages}
            onClick={() => setPage((p) => p + 1)}
            className="px-3 py-1 border border-gray-300 rounded-md disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

function SyncTab() {
  const [result, setResult] = useState<{ message: string; cves_refreshed: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const handleSync = async () => {
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const res = await adminApi.triggerSync();
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sync failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="bg-white border border-gray-200 rounded-lg p-6 max-w-xl space-y-4">
      <p className="text-sm text-gray-600">
        The local CVE cache automatically refreshes daily from the NVD REST API v2 (FR-10). You can also
        trigger an on-demand refresh of CVEs modified in the last 24 hours here.
      </p>
      <button
        onClick={handleSync}
        disabled={running}
        className="bg-brand hover:bg-brand-dark disabled:opacity-50 text-white text-sm font-semibold rounded-md px-4 py-2"
      >
        {running ? "Syncing…" : "Sync now"}
      </button>
      {error && <ErrorAlert message={error} />}
      {result && (
        <div className="bg-green-50 border border-green-200 text-green-700 text-sm rounded-md px-4 py-3">
          {result.message}
        </div>
      )}
    </div>
  );
}

export default function AdminPage() {
  const [tab, setTab] = useState<"users" | "audit" | "sync">("users");

  const tabs: { key: typeof tab; label: string }[] = [
    { key: "users", label: "User Accounts" },
    { key: "audit", label: "Audit Logs" },
    { key: "sync", label: "Database Sync" },
  ];

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold text-gray-900">Administration</h1>
      <div className="flex gap-2 border-b border-gray-200">
        {tabs.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`px-4 py-2 text-sm font-medium border-b-2 -mb-px ${
              tab === t.key ? "border-brand text-brand" : "border-transparent text-gray-500 hover:text-gray-700"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "users" && <UsersTab />}
      {tab === "audit" && <AuditLogTab />}
      {tab === "sync" && <SyncTab />}
    </div>
  );
}
