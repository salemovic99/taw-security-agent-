"use client";

import { X } from "lucide-react";
import { useState, type FormEvent } from "react";

import { useSession } from "@/components/session";
import { Button, Card, ErrorMessage, Input, Loading, Select } from "@/components/ui";
import { api, useApi, type Assignment, type Role, type User } from "@/lib/api";
import { formatDate } from "@/lib/utils";

type Props = { user: User; onChanged: () => void; onClose: () => void };

export function UserAccess({ user, onChanged, onClose }: Props) {
  const { me, can } = useSession();
  const assignments = useApi<Assignment[]>(`/users/${user.id}/role-assignments`);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const own = user.id === me.user.id;

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      assignments.reload();
      onChanged();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  function revoke(assignment: Assignment) {
    if (window.confirm(`Remove the role "${assignment.role_name}" from ${user.email}?`)) {
      void run(() => api(`/role-assignments/${assignment.id}`, "DELETE"));
    }
  }

  function toggleActive() {
    const question = user.is_active
      ? `Deactivate ${user.email}? They lose access immediately.`
      : `Activate ${user.email}? Their roles apply again.`;
    if (window.confirm(question)) {
      void run(() => api(`/users/${user.id}`, "PATCH", { is_active: !user.is_active }));
    }
  }

  return (
    <Card aria-label={`Access of ${user.email}`} className="space-y-4 text-sm">
      <div className="flex items-start gap-2">
        <div className="mr-auto min-w-0">
          <h2 className="font-medium">{user.display_name ?? user.email}</h2>
          <p className="truncate text-muted-foreground">{user.email}</p>
        </div>
        <Button variant="ghost" size="icon" aria-label="Close" onClick={onClose}>
          <X />
        </Button>
      </div>
      {error && <ErrorMessage error={error} />}

      <div>
        <h3 className="font-medium">Roles</h3>
        {assignments.error && <ErrorMessage error={assignments.error} onRetry={assignments.reload} />}
        {!assignments.data && !assignments.error && <Loading />}
        {assignments.data?.length === 0 && <p className="mt-1 text-muted-foreground">No roles, so no access.</p>}
        <ul className="mt-2 space-y-2">
          {assignments.data?.map((assignment) => (
            <li key={assignment.id} className="flex items-center gap-2 rounded-md border p-2">
              <div className="mr-auto">
                {assignment.role_name}
                <span className="block text-xs text-muted-foreground">
                  {assignment.site_name ?? "All sites"}
                  {assignment.expires_at && `, until ${formatDate(assignment.expires_at)}`}
                </span>
              </div>
              {can("role_assignments:manage") && (
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={busy}
                  aria-label={`Remove ${assignment.role_name}`}
                  onClick={() => revoke(assignment)}
                >
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
      </div>

      {can("role_assignments:manage") &&
        (own ? (
          <p className="text-muted-foreground">Another administrator must change your own roles.</p>
        ) : (
          user.is_active && <GrantForm user={user} busy={busy} run={run} />
        ))}

      {can("users:manage") && !own && (
        <Button variant={user.is_active ? "destructive" : "outline"} disabled={busy} onClick={toggleActive}>
          {user.is_active ? "Deactivate user" : "Activate user"}
        </Button>
      )}
    </Card>
  );
}

type GrantProps = { user: User; busy: boolean; run: (action: () => Promise<unknown>) => Promise<void> };

function GrantForm({ user, busy, run }: GrantProps) {
  const { me } = useSession();
  const roles = useApi<Role[]>("/roles");
  const [roleId, setRoleId] = useState("");
  const role = roles.data?.find((item) => item.id === roleId);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const until = String(form.get("until") ?? "");
    void run(() =>
      api(`/users/${user.id}/role-assignments`, "POST", {
        role_id: roleId,
        site_id: form.get("site") || null,
        // The whole chosen day, in Riyadh time (UTC+3 all year).
        expires_at: until ? `${until}T23:59:59+03:00` : null,
      }),
    );
  }

  if (roles.error) return <ErrorMessage error={roles.error} onRetry={roles.reload} />;
  return (
    <form onSubmit={submit} className="space-y-3 border-t pt-4">
      <h3 className="font-medium">Add a role</h3>
      <label className="block space-y-1">
        <span>Role</span>
        <Select required value={roleId} onChange={(event) => setRoleId(event.target.value)}>
          <option value="">Choose a role</option>
          {roles.data?.map((item) => (
            <option key={item.id} value={item.id}>
              {item.name}
            </option>
          ))}
        </Select>
      </label>
      <label className="block space-y-1">
        <span>Site</span>
        <Select name="site" key={roleId} required={!role?.organization_wide}>
          <option value="">{role?.organization_wide ? "All sites" : "Choose a site"}</option>
          {me.sites.map((site) => (
            <option key={site.id} value={site.id}>
              {site.name}
            </option>
          ))}
        </Select>
      </label>
      <label className="block space-y-1">
        <span>Last day (optional)</span>
        <Input type="date" name="until" />
      </label>
      <Button type="submit" disabled={busy || !roleId}>
        Add role
      </Button>
    </form>
  );
}
