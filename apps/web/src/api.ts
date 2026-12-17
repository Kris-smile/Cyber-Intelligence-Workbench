export type Session = {
  user: { id: string; login: string; role: "admin" | "analyst" };
  csrf_token: string;
};

export type PageMetadata = { page: number; page_size: number; total: number; total_pages: number };

export type Envelope<T> = {
  data: T;
  next_cursor?: string | null;
  pagination?: PageMetadata;
};

export class ApiError extends Error {
  constructor(readonly status: number, readonly requestId?: string) {
    super(`HTTP ${status}`);
  }
}

export async function requestEnvelope<T>(path: string, init?: RequestInit): Promise<Envelope<T>> {
  const response = await fetch(`/api/v1${path}`, init);
  if (!response.ok) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  if (response.status === 204) return { data: undefined as T };
  return await response.json() as Envelope<T>;
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  return (await requestEnvelope<T>(path, init)).data;
}
