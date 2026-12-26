export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("X-KeksAuth-CSRF", "1");
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(path, {
    ...init,
    headers,
    credentials: "include",
    cache: "no-store",
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const isJson = (response.headers.get("Content-Type") || "").includes("application/json");
  const data = isJson ? await response.json() : await response.text();

  if (!response.ok) {
    let message =
      document.documentElement.lang === "en"
        ? `Request failed (${response.status})`
        : `Ошибка запроса (${response.status})`;
    if (data && typeof data === "object") {
      if ("detail" in data) {
        const detail = (data as { detail: unknown }).detail;
        if (typeof detail === "string") {
          message = detail;
        } else if (Array.isArray(detail) && detail.length > 0) {
          const first = detail[0] as { msg?: string };
          message = first.msg || message;
        }
      } else if ("error_description" in data) {
        message = String((data as { error_description: unknown }).error_description);
      }
    }
    throw new ApiError(message, response.status);
  }

  return data as T;
}

const OAUTH_KEYS = [
  "client_id",
  "redirect_uri",
  "response_type",
  "scope",
  "state",
  "nonce",
  "code_challenge",
  "code_challenge_method",
] as const;

export function extractOAuthQuery(query: Record<string, unknown>): URLSearchParams | null {
  if (!query.client_id || !query.redirect_uri) {
    return null;
  }
  const params = new URLSearchParams();
  for (const key of OAUTH_KEYS) {
    const val = query[key];
    if (typeof val === "string" && val.length > 0) {
      params.set(key, val);
    }
  }
  if (!params.has("response_type")) {
    params.set("response_type", "code");
  }
  return params;
}
