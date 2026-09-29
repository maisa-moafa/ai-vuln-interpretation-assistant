import { SystemStatus } from "../types";
import { apiRequest } from "./client";

export function getSystemStatus() {
  return apiRequest<SystemStatus>("/system/status", { auth: false });
}
