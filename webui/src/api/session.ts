import { apiRequest, AuthenticationError, HttpError, requestJson, rotateOwnerSession, withNodeReadDeadline } from "./client";

export type OwnerSession = {
  authenticated: boolean;
  password_configured?: boolean;
  passwordless_login?: boolean;
  desktop_os_owner?: boolean;
};

export const SESSION_QUERY_KEY = ["owner-session"] as const;

export function ownerPasswordErrorKey(error: unknown): string {
  if (error instanceof AuthenticationError) return "owner_auth.session.expired";
  const code =
    error instanceof HttpError
      ? (error.payload as { code?: unknown } | null)?.code
      : error instanceof Error
        ? error.message
        : undefined;
  if (typeof code === "string") {
    switch (code) {
      case "incorrect_password": return "owner_auth.password.incorrect";
      case "invalid_password": return "owner_auth.password.invalid";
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
  const { response, payload } = await withNodeReadDeadline(signal =>
    requestJson<OwnerSession & { error?: string; message?: string; code?: string }>("/api/v1/auth/session", { signal }),
  );
  if (!response.ok) throw new HttpError(response.status, payload as never);
  if (!payload || typeof payload.authenticated !== "boolean") throw new Error("Owner session response is invalid");
  if (!payload.authenticated && payload.passwordless_login) return loginWithPassword();
  return payload;
}

async function passwordRequest(path: string, method: string, body: object): Promise<OwnerSession> {
  const { response, payload } = await requestJson<OwnerSession & { code?: string; error?: string; message?: string }>(path, {
    method,
    body: JSON.stringify(body),
  });
  if (!response.ok || !payload) {
    throw new HttpError(response.status, payload as never);
  }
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
