const API_KEY_STORAGE = "aeroshield_api_key";
const ANALYST_STORAGE = "aeroshield_analyst_name";

export function getStoredApiKey(): string {
  try {
    return window.localStorage.getItem(API_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(key: string): void {
  try {
    if (key.trim()) window.localStorage.setItem(API_KEY_STORAGE, key.trim());
    else window.localStorage.removeItem(API_KEY_STORAGE);
  } catch {
    // ignore storage errors
  }
}

export function getStoredAnalyst(): string {
  try {
    return window.localStorage.getItem(ANALYST_STORAGE) || "soc-analyst";
  } catch {
    return "soc-analyst";
  }
}

export function setStoredAnalyst(name: string): void {
  try {
    window.localStorage.setItem(ANALYST_STORAGE, name.trim() || "soc-analyst");
  } catch {
    // ignore storage errors
  }
}

export function apiHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  const key = getStoredApiKey();
  if (key) headers["X-API-Key"] = key;
  headers["X-Analyst"] = getStoredAnalyst();
  return headers;
}

export function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const baseHeaders = (init.headers as Record<string, string>) || {};
  return fetch(input, {
    ...init,
    headers: apiHeaders(baseHeaders),
  });
}
