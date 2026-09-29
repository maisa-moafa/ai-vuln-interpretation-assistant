import { TokenResponse, User } from "../types";
import { apiRequest } from "./client";

export function register(email: string, full_name: string, password: string) {
  return apiRequest<TokenResponse>("/auth/register", {
    method: "POST",
    auth: false,
    body: { email, full_name, password },
  });
}

export function login(email: string, password: string) {
  return apiRequest<TokenResponse>("/auth/login", {
    method: "POST",
    auth: false,
    body: { email, password },
  });
}

export function me() {
  return apiRequest<User>("/auth/me");
}
