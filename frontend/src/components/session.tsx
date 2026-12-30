"use client";

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

import { ErrorMessage, Loading } from "@/components/ui";
import { ApiError, api, setCsrfToken, type Me } from "@/lib/api";

type Session = { me: Me; refresh: () => void };
const SessionContext = createContext<Session | null>(null);

/** Permission checks here only decide what is shown. The API checks every request itself. */
export function useSession() {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession must be used inside SessionProvider");
  const { me, refresh } = session;
  const everywhere = (permission: string) => me.organization_permissions.includes(permission);
  const inSite = (permission: string, siteId: string) =>
    everywhere(permission) ||
    me.site_permissions.some((entry) => entry.site_id === siteId && entry.permissions.includes(permission));
  return {
    me,
    refresh,
    /** For the whole organization. */
    can: everywhere,
    canInSite: inSite,
    canSomewhere: (permission: string) =>
      everywhere(permission) || me.site_permissions.some((entry) => entry.permissions.includes(permission)),
    sitesWith: (permission: string) => me.sites.filter((site) => inSite(permission, site.id)),
    siteName: (id: string) => me.sites.find((site) => site.id === id)?.name ?? "Inactive site",
  };
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [version, setVersion] = useState(0);
  const refresh = useCallback(() => setVersion((value) => value + 1), []);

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
  }, [version]);

  if (error) {
    return (
      <main className="mx-auto max-w-lg p-8">
        <ErrorMessage error={error} onRetry={() => window.location.reload()} />
      </main>
    );
  }
  if (!me) return <Loading label="Checking your session" />;
  return <SessionContext value={{ me, refresh }}>{children}</SessionContext>;
}
