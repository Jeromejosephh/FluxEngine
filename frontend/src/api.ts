const BASE_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("token");
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  });

  if (!res.ok) {
    const error = await res.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(error.detail || "Request failed");
  }

  if (res.status === 204) return undefined as T;
  return res.json();
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body: unknown) =>
    request<T>(path, { method: "POST", body: JSON.stringify(body) }),
  put: <T>(path: string, body: unknown) =>
    request<T>(path, { method: "PUT", body: JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: "DELETE" }),
};

// Auth
function postLogin(email: string, password: string, signal?: AbortSignal): Promise<Response> {
  return fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username: email, password }),
    signal,
  });
}

export async function login(email: string, password: string): Promise<{ access_token: string }> {
  const res = await postLogin(email, password);
  if (!res.ok) throw new Error("Invalid credentials");
  return res.json();
}

// The free server sleeps when nobody is using it, so start it before it's needed
export function wakeServer(): void {
  fetch(`${BASE_URL}/health`).catch(() => {});
}

// Keeps trying while the server wakes up. Its host answers with errors until then
export async function loginWhenAwake(
  email: string,
  password: string,
  giveUpAfterMs = 60_000
): Promise<{ access_token: string }> {
  const deadline = Date.now() + giveUpAfterMs;
  while (Date.now() < deadline) {
    const res = await postLogin(email, password, AbortSignal.timeout(deadline - Date.now())).catch(() => null);
    if (res?.ok) return res.json();
    // The server is up and said no, so trying again won't help
    if (res && res.status < 500) throw new Error("Sign-in was refused");
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error("The server didn't wake up");
}

export async function register(email: string, password: string, full_name: string) {
  return api.post("/api/auth/register", { email, password, full_name });
}

export async function getMe() {
  return api.get("/api/auth/me");
}
