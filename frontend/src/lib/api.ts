"use client";

import { useCallback, useEffect, useState } from "react";

export type User = {
  id: string;
  display_name: string | null;
  email: string;
  department: string | null;
  job_title: string | null;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
};
export type Site = { id: string; code: string; name: string; timezone: string | null };
export type Me = {
  user: User;
  sites: Site[];
  organization_permissions: string[];
  site_permissions: { site_id: string; permissions: string[] }[];
  csrf_token: string;
};
export type Page<T> = { items: T[]; total: number; limit: number; offset: number };
export type Role = {
  id: string;
  code: string;
  name: string;
  description: string | null;
  is_system_role: boolean;
  organization_wide: boolean;
  permissions: string[];
};
export type Permission = { code: string; module: string; action: string; restricted: boolean };
export type Assignment = {
  id: string;
  role_id: string;
  role_name: string;
  site_id: string | null;
  site_name: string | null;
  granted_at: string;
  expires_at: string | null;
};

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly correlationId?: string,
  ) {
    super(message);
  }
}

let csrfToken = "";
export function setCsrfToken(token: string) {
  csrfToken = token;
}

export async function api<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      signal,
      cache: "no-store",
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(method === "GET" ? {} : { "X-CSRF-Token": csrfToken }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (cause) {
    if (signal?.aborted) throw cause;
    throw new ApiError(0, "network", "The server could not be reached. Check your connection and try again.");
  }
  if (!response.ok) {
    const error = (await response.json().catch(() => null))?.error;
    if (response.status === 401 && window.location.pathname !== "/login") {
      const next = window.location.pathname + window.location.search;
      window.location.assign(`/login?next=${encodeURIComponent(next)}`);
    }
    throw new ApiError(
      response.status,
      error?.code ?? "unknown",
      response.status === 429 ? "Too many requests. Wait a moment and try again." : (error?.message ?? "The request failed."),
      error?.correlation_id,
    );
  }
  return response.status === 204 ? (undefined as T) : response.json();
}

type Result<T> = { path: string; version: number; data?: T; error?: Error };

/** Loads a path. While reloading, the previous data for the same path stays visible. */
export function useApi<T>(path: string) {
  const [version, setVersion] = useState(0);
  const [result, setResult] = useState<Result<T> | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api<T>(path, "GET", undefined, controller.signal).then(
      (data) => setResult({ path, version, data }),
      (error: Error) => {
        if (!controller.signal.aborted) setResult({ path, version, error });
      },
    );
    return () => controller.abort();
  }, [path, version]);

  const reload = useCallback(() => setVersion((value) => value + 1), []);
  const current = result?.path === path ? result : null;
  return {
    data: current?.data,
    error: current?.error,
    loading: current === null || current.version !== version,
    reload,
  };
}
