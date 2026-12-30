"use client";

import { useState, type FormEvent } from "react";

import { useSession } from "@/components/session";
import { Badge, Button, Card, ErrorMessage, Input, Loading, PageHeader } from "@/components/ui";
import { api, useApi, type Permission, type Role } from "@/lib/api";
import { cn } from "@/lib/utils";

export default function RolesPage() {
  const { can } = useSession();
  const roles = useApi<Role[]>("/roles");
  const permissions = useApi<Permission[]>("/permissions");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const error = roles.error ?? permissions.error;

  function reload() {
    roles.reload();
    permissions.reload();
  }

  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!roles.data || !permissions.data) return <Loading />;
  const selected = roles.data.find((role) => role.id === selectedId) ?? roles.data[0];

  return (
    <>
      <PageHeader
        title="Roles and permissions"
        description="Built-in roles are fixed. Create a custom role when none of them fits."
      />
      <div className="grid items-start gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <div className="space-y-4">
          <ul className="space-y-1 rounded-lg border bg-card p-2">
            {roles.data.map((role) => (
              <li key={role.id}>
                <button
                  type="button"
                  aria-pressed={role.id === selected?.id}
                  className={cn(
                    "flex w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm hover:bg-muted",
                    role.id === selected?.id && "bg-muted font-medium",
                  )}
                  onClick={() => setSelectedId(role.id)}
                >
                  <span className="mr-auto">{role.name}</span>
                  {!role.is_system_role && <Badge>Custom</Badge>}
                </button>
              </li>
            ))}
          </ul>
          {can("roles:manage") && (
            <CreateRole
              onCreated={(role) => {
                setSelectedId(role.id);
                roles.reload();
              }}
            />
          )}
        </div>
        {selected && (
          <RolePermissions
            key={selected.id}
            role={selected}
            permissions={permissions.data}
            editable={can("roles:manage") && !selected.is_system_role}
            onSaved={roles.reload}
          />
        )}
      </div>
    </>
  );
}

function CreateRole({ onCreated }: { onCreated: (role: Role) => void }) {
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = new FormData(element);
    setBusy(true);
    setError(null);
    try {
      onCreated(await api<Role>("/roles", "POST", { code: form.get("code"), name: form.get("name") }));
      element.reset();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <form onSubmit={submit} className="space-y-3 text-sm">
        <h2 className="font-medium">New custom role</h2>
        {error && <ErrorMessage error={error} />}
        <label className="block space-y-1">
          <span>Name</span>
          <Input name="name" required maxLength={100} />
        </label>
        <label className="block space-y-1">
          <span>Code</span>
          <Input
            name="code"
            required
            pattern="[a-z][a-z0-9_]{2,49}"
            title="3 to 50 lowercase letters, digits or underscores, starting with a letter"
            placeholder="branch_reader"
          />
        </label>
        <Button type="submit" disabled={busy}>
          Create role
        </Button>
      </form>
    </Card>
  );
}

type PermissionsProps = { role: Role; permissions: Permission[]; editable: boolean; onSaved: () => void };

function RolePermissions({ role, permissions, editable, onSaved }: PermissionsProps) {
  const [chosen, setChosen] = useState(() => new Set(role.permissions));
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const modules = Map.groupBy(permissions, (permission) => permission.module);
  const changed = chosen.size !== role.permissions.length || role.permissions.some((code) => !chosen.has(code));

  function toggle(code: string) {
    const next = new Set(chosen);
    if (!next.delete(code)) next.add(code);
    setChosen(next);
  }

  async function save() {
    setBusy(true);
    setError(null);
    try {
      await api(`/roles/${role.id}/permissions`, "PUT", { permissions: [...chosen] });
      onSaved();
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="space-y-4 text-sm">
      <div>
        <h2 className="font-medium">{role.name}</h2>
        <p className="text-muted-foreground">
          {role.description ?? "Custom role."}{" "}
          {role.organization_wide ? "Can be granted for all sites or one site." : "Granted per site."}
        </p>
      </div>
      {error && <ErrorMessage error={error} />}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {[...modules].map(([module, items]) => (
          <fieldset key={module} className="rounded-md border p-3">
            <legend className="px-1 font-medium">{module.replaceAll("_", " ")}</legend>
            {items.map((permission) => (
              <label key={permission.code} className="flex items-center gap-2 py-0.5">
                <input
                  type="checkbox"
                  className="accent-primary"
                  checked={chosen.has(permission.code)}
                  disabled={!editable || permission.restricted}
                  onChange={() => toggle(permission.code)}
                />
                {permission.action}
                {editable && permission.restricted && (
                  <span className="text-xs text-muted-foreground">administrators only</span>
                )}
              </label>
            ))}
          </fieldset>
        ))}
      </div>
      {editable && (
        <Button onClick={save} disabled={busy || !changed}>
          Save permissions
        </Button>
      )}
    </Card>
  );
}
