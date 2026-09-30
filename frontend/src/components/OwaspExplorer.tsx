import { useEffect, useState } from "react";
import { explainOwaspCategory, getOwaspCategories } from "../api/vulnerabilities";
import { ApiError, OwaspCategoryOption, OwaspMapping } from "../types";
import { ErrorAlert, Spinner } from "./Common";

// Table 8, input type 5: "OWASP Category -> OWASP Mapper + LLM -> Category
// Analysis" - a direct category picker independent of any CVE. This is a
// standalone feature distinct from the automatic CVE->OWASP mapping shown
// on the Results page.
export default function OwaspExplorer() {
  const [categories, setCategories] = useState<OwaspCategoryOption[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [result, setResult] = useState<OwaspMapping | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getOwaspCategories()
      .then((cats) => {
        setCategories(cats);
        if (cats.length > 0) setSelected(cats[0].category_id);
      })
      .catch(() => setCategories([]));
  }, []);

  const handleExplain = async () => {
    if (!selected) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const mapping = await explainOwaspCategory(selected);
      setResult(mapping);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not explain this OWASP category right now.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="bg-white border border-gray-200 rounded-lg p-6">
      <h2 className="text-sm font-bold text-gray-900 mb-1">Explore an OWASP Top 10:2021 Category</h2>
      <p className="text-xs text-gray-500 mb-4">
        Pick a category directly (no CVE needed) to get a plain-language explanation with a
        real-world attack example.
      </p>
      <div className="flex flex-col sm:flex-row gap-3">
        <select
          value={selected}
          onChange={(e) => setSelected(e.target.value)}
          className="flex-1 border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand"
        >
          {categories.map((c) => (
            <option key={c.category_id} value={c.category_id}>
              {c.category_id} &middot; {c.category_name}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={handleExplain}
          disabled={loading || !selected}
          className="bg-brand hover:bg-brand-dark disabled:opacity-50 text-white font-semibold rounded-md px-4 py-2 text-sm"
        >
          {loading ? "Explaining…" : "Explain Category"}
        </button>
      </div>

      {loading && <div className="mt-4"><Spinner label="Asking the AI engine…" /></div>}
      {error && (
        <div className="mt-4">
          <ErrorAlert message={error} />
        </div>
      )}
      {result && !loading && (
        <div className="mt-4 border border-gray-200 rounded-lg p-4 bg-gray-50">
          <span className="bg-brand text-white text-xs font-bold rounded px-2 py-1">
            {result.category_id} &middot; {result.category_name}
          </span>
          <p className="text-sm text-gray-700 mt-2 whitespace-pre-line">{result.explanation}</p>
        </div>
      )}
    </div>
  );
}
