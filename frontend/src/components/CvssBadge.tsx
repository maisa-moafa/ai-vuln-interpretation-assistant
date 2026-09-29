
const SEVERITY_CLASS: Record<string, string> = {
  Critical: "badge-critical",
  High: "badge-high",
  Medium: "badge-medium",
  Low: "badge-low",
  None: "badge-none",
  Unknown: "badge-unknown",
};

export default function CvssBadge({ score, severity }: { score: number; severity: string }) {
  const className = SEVERITY_CLASS[severity] || "badge-unknown";
  return (
    <span className={`inline-flex items-center gap-2 rounded px-3 py-1 text-sm font-bold ${className}`}>
      {severity.toUpperCase()} &middot; {score.toFixed(1)}
    </span>
  );
}
