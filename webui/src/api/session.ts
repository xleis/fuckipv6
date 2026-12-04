import { apiRequest, AuthenticationError, requestJson, rotateOwnerSession } from "./client";

export type OwnerSession = {
  authenticated: boolean;
  password_configured?: boolean;
  passwordless_login?: boolean;
  desktop_os_owner?: boolean;
};

export const SESSION_QUERY_KEY = ["owner-session"] as const;

export function ownerPasswordErrorKey(error: unknown): string {
  if (error instanceof AuthenticationError) return "owner_auth.session.expired";
  if (error instanceof Error) {
    switch (error.message) {
      case "incorrect_password": return "owner_auth.password.incorrect";
      case "invalid_password": return "owner_auth.password.invalid";
      case "public_password_required": return "owner_auth.password.public_required";
      case "rate_limited": return "owner_auth.password.rate_limited";
    }
  }
  return "common.operation_failed_generic";
}

export type LanguagePreference = "system" | "zh-CN" | "en";

export type LanguageSettings = {
  preference: LanguagePreference;
};

export async function loadOwnerSession(): Promise<OwnerSession> {
  const { response, payload } = await requestJson<OwnerSession>("/api/v1/auth/session");
  if (!response.ok) throw new Error(`Unable to read owner session (HTTP ${response.status})`);
  if (!payload || typeof payload.authenticated !== "boolean") throw new Error("Owner session response is invalid");
  if (!payload.authenticated && payload.passwordless_login) return loginWithPassword();
  return payload;
}

async function passwordRequest(path: string, method: string, body: object): Promise<OwnerSession> {
  const { response, payload } = await requestJson<OwnerSession & { code?: string }>(path, {
    method,
    body: JSON.stringify(body),
  });
  if (!response.ok || !payload) throw new Error(payload?.code || `HTTP ${response.status}`);
  return payload;
}

export function loginWithPassword(password?: string): Promise<OwnerSession> {
  return passwordRequest("/api/v1/auth/password/login", "POST", { password });
}

export function reauthenticateWithPassword(password?: string): Promise<OwnerSession> {
  return rotateOwnerSession(passwordRequest("/api/v1/auth/password/reauth", "POST", { password }));
}

export function updateOwnerPassword(current: string, next: string): Promise<OwnerSession> {
  return rotateOwnerSession(passwordRequest("/api/v1/auth/password", "PUT", {
    current_password: current,
    new_password: next,
  }));
}

export async function logoutOwnerSession(): Promise<void> {
  const { response } = await requestJson("/api/v1/auth/logout", { method: "POST" });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
}

export async function loadLanguagePreference(): Promise<LanguagePreference> {
  const payload = await apiRequest<LanguageSettings>("/api/v1/settings/language");
  return payload.preference;
}

export async function saveLanguagePreference(preference: LanguagePreference): Promise<LanguagePreference> {
  const payload = await apiRequest<LanguageSettings>("/api/v1/settings/language", {
    method: "PUT",
    body: JSON.stringify({ preference }),
  });
  return payload.preference;
}
