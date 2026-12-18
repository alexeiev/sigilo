export type Provider = Readonly<{id: string; kind: 'openshift' | 'keycloak' | 'oidc' | 'ibm' | 'local'; label?: string; bootstrap?: boolean; setup_url?: string; workspace_url?: string}>;
export type Principal = Readonly<{id: string; display_name?: string; provider: string; recipient: boolean; roles: readonly string[]}>;
export type Policy = Readonly<{
  ttl_min_seconds: number;
  ttl_default_seconds: number;
  ttl_max_seconds: number;
  custom_ttl_enabled: boolean;
  max_plaintext_bytes: number;
  access_policies: readonly ('public' | 'authenticated')[];
}>;

export class APIError extends Error {
  constructor(readonly status: number) {
    super('Request refused');
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
  });
  if (!response.ok) throw new APIError(response.status);
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export async function authenticatedRequest<T>(path: string, method: 'POST' | 'PUT' | 'DELETE', body?: unknown): Promise<T> {
  const {csrf_token} = await api<{csrf_token: string}>('/api/v1/csrf');
  return api<T>(path, {
    method,
    headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export function code(error: unknown): number {
  return error instanceof APIError ? error.status : 0;
}
