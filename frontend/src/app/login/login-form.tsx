"use client";

import { useState, type FormEvent } from "react";

import { Button, ErrorMessage, Loading, Select } from "@/components/ui";
import { api, useApi } from "@/lib/api";

const ERRORS: Record<string, string> = {
  expired: "The sign-in took too long or was started in another browser. Try again.",
  cancelled: "The sign-in was cancelled.",
  account_unavailable: "This account cannot sign in. Contact an administrator.",
  not_initialized: "The platform is not set up yet. Contact an administrator.",
};

const DEMO_USERS = [
  ["administrator", "Administrator"],
  ["security.analyst", "Security Analyst"],
  ["it.technician", "IT Technician"],
  ["it.manager", "IT Manager"],
  ["risk.approver", "Risk Approver"],
  ["auditor", "Auditor"],
  ["management.viewer", "Management Viewer"],
  ["no.access", "User without a role"],
];

/** Only a path on this site. The backend applies the same rule to its own redirect. */
function localPath(path: string) {
  try {
    const url = new URL(path, window.location.origin);
    // "//example.com" would be another site, even though it looks like a path.
    const isLocal = url.origin === window.location.origin && !url.pathname.startsWith("//");
    return isLocal ? url.pathname + url.search : "/";
  } catch {
    return "/";
  }
}

export function LoginForm({ next, error }: { next: string; error?: string }) {
  const config = useApi<{ mode: "entra" | "dev" }>("/auth/config");
  const [failure, setFailure] = useState<Error | null>(
    error ? new Error(ERRORS[error] ?? "The sign-in failed. Try again.") : null,
  );
  const [busy, setBusy] = useState(false);

  async function signInAsDemoUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const user = new FormData(event.currentTarget).get("user");
    setBusy(true);
    setFailure(null);
    try {
      await api("/auth/dev-login", "POST", { email: `${user}@example.test` });
      window.location.assign(localPath(next));
    } catch (reason) {
      setFailure(reason as Error);
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      {failure && <ErrorMessage error={failure} />}
      {config.error && <ErrorMessage error={config.error} onRetry={config.reload} />}
      {!config.data && !config.error && <Loading />}
      {config.data?.mode === "entra" && (
        <Button
          className="w-full"
          onClick={() => window.location.assign(`/api/v1/auth/login?next=${encodeURIComponent(next)}`)}
        >
          Sign in with Microsoft
        </Button>
      )}
      {config.data?.mode === "dev" && (
        <form onSubmit={signInAsDemoUser} className="space-y-3">
          <label className="block space-y-1 text-sm">
            <span>Synthetic user (development only)</span>
            <Select name="user">
              {DEMO_USERS.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </label>
          <Button type="submit" className="w-full" disabled={busy}>
            Sign in
          </Button>
        </form>
      )}
    </div>
  );
}
