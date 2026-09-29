import { InterpretationReport, PaginatedHistory } from "../types";
import { apiDownload, apiRequest } from "./client";

export function listHistory(page = 1, page_size = 10, search?: string) {
  return apiRequest<PaginatedHistory>("/history", {
    query: { page, page_size, search },
  });
}

export function getHistoryItem(id: string) {
  return apiRequest<InterpretationReport>(`/history/${id}`);
}

export async function exportReport(id: string, format: "pdf" | "json", filename: string) {
  const blob = await apiDownload(`/history/${id}/export`, { format });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${filename}.${format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}
