
export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-gray-500 text-sm py-4">
      <span className="w-4 h-4 border-2 border-gray-300 border-t-brand rounded-full animate-spin" />
      {label}
    </div>
  );
}

export function ErrorAlert({ message }: { message: string }) {
  return (
    <div className="bg-red-50 border border-red-200 text-red-700 text-sm rounded-md px-4 py-3">{message}</div>
  );
}

export function SeverityPill({ severity }: { severity?: string | null }) {
  if (!severity) return <span className="text-gray-400 text-xs">N/A</span>;
  const colorMap: Record<string, string> = {
    Critical: "bg-red-100 text-red-700",
    High: "bg-orange-100 text-orange-700",
    Medium: "bg-amber-100 text-amber-700",
    Low: "bg-green-100 text-green-700",
  };
  const cls = colorMap[severity] || "bg-gray-100 text-gray-600";
  return <span className={`text-xs font-semibold rounded px-2 py-0.5 ${cls}`}>{severity}</span>;
}
