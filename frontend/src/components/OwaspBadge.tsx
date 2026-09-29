import { CweInfo, OwaspMapping } from "../types";

export default function OwaspBadge({ mapping, cwe }: { mapping: OwaspMapping; cwe?: CweInfo | null }) {
  return (
    <div className="border border-gray-200 rounded-lg p-4 bg-white">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="bg-brand text-white text-xs font-bold rounded px-2 py-1">
          {mapping.category_id} &middot; {mapping.category_name}
        </span>
        {cwe && (
          <span className="bg-gray-200 text-gray-700 text-xs font-bold rounded px-2 py-1">{cwe.cwe_id}</span>
        )}
      </div>
      <p className="text-sm text-gray-700">{mapping.explanation}</p>
    </div>
  );
}
