/**
 * Holds the most recently generated interpretation report in memory so the
 * Query screen can hand it off to the Results screen without re-fetching.
 * When a report is opened from History instead, ResultsPage fetches it by
 * id directly (see pages/ResultsPage.tsx).
 */
import React, { createContext, useContext, useState } from "react";
import { InterpretationReport } from "../types";

interface ReportContextValue {
  currentReport: InterpretationReport | null;
  setCurrentReport: (report: InterpretationReport | null) => void;
}

const ReportContext = createContext<ReportContextValue | undefined>(undefined);

export function ReportProvider({ children }: { children: React.ReactNode }) {
  const [currentReport, setCurrentReport] = useState<InterpretationReport | null>(null);
  return (
    <ReportContext.Provider value={{ currentReport, setCurrentReport }}>{children}</ReportContext.Provider>
  );
}

export function useReport(): ReportContextValue {
  const ctx = useContext(ReportContext);
  if (!ctx) throw new Error("useReport must be used within a ReportProvider");
  return ctx;
}
