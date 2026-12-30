"use client";

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

import { ErrorMessage, Loading } from "@/components/ui";
import { ApiError, api, setCsrfToken, type Me } from "@/lib/api";

const SessionContext = createContext<Me | null>(null);

export function useSession() {
  const me = useContext(SessionContext);
  if (!me) throw new Error("useSession must be used inside SessionProvider");
  return {
    me,
    /** Only decides what is shown. The API checks every request itself. */
    can: (permission: string) => me.organization_permissions.includes(permission),
  };
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<Error | null>(null);

  useEffect(() => {
    api<Me>("/auth/me").then(
      (value) => {
        setCsrfToken(value.csrf_token);
        setMe(value);
      },
      (reason: Error) => {
        // On 401 the browser is already on its way to the login page.
        if (!(reason instanceof ApiError && reason.status === 401)) setError(reason);
      },
    );
  }, []);

  if (error) {
    return (
      <main className="mx-auto max-w-lg p-8">
        <ErrorMessage error={error} onRetry={() => window.location.reload()} />
      </main>
    );
  }
  if (!me) return <Loading label="Checking your session" />;
  return <SessionContext value={me}>{children}</SessionContext>;
}
