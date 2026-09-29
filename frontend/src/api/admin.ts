import { AuditLogItem, PaginatedAuditLogs, Role, User } from "../types";
import { apiRequest } from "./client";

export function listUsers() {
  return apiRequest<User[]>("/admin/users");
}

export function updateUserRole(userId: string, role: Role) {
  return apiRequest<User>(`/admin/users/${userId}/role`, {
    method: "PATCH",
    body: { role },
  });
}

export function deactivateUser(userId: string) {
  return apiRequest<User>(`/admin/users/${userId}/deactivate`, { method: "PATCH" });
}

export function listAuditLogs(page = 1, page_size = 25) {
  return apiRequest<PaginatedAuditLogs>("/admin/audit-logs", { query: { page, page_size } });
}

export function triggerSync() {
  return apiRequest<{ triggered_at: string; cves_refreshed: number; message: string }>("/admin/sync", {
    method: "POST",
  });
}

export type { AuditLogItem };
