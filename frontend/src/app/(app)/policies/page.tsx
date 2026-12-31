"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useState, type FormEvent } from "react";

import { readRule, RuleFields } from "@/app/(app)/policies/rule-fields";
import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Badge, Button, Card, ErrorMessage, Input, Loading, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type Policy, type PolicyVersion } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function PoliciesPage() {
  const { canSomewhere, siteName } = useSession();
  const list = useList<Policy>("/security-policies", "name", { fromUrl: true });
  const [adding, setAdding] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = list.data?.items.find((policy) => policy.id === selectedId);

  const columns: ColumnDef<Policy>[] = [
    { id: "name", header: "Name", enableSorting: true, cell: ({ row }) => row.original.name },
    { id: "code", header: "Code", enableSorting: true, cell: ({ row }) => row.original.code },
    { id: "category", header: "Category", enableSorting: true, cell: ({ row }) => label(row.original.category) },
    {
      id: "scope",
      header: "Applies to",
      cell: ({ row }) => (row.original.site_id ? siteName(row.original.site_id) : "All sites"),
    },
    {
      id: "status",
      header: "Status",
      cell: ({ row }) => (
        <Badge tone={row.original.status === "active" ? "good" : "neutral"}>{label(row.original.status)}</Badge>
      ),
    },
    {
      id: "open",
      header: "",
      cell: ({ row }) => (
        <Button
          size="sm"
          variant="outline"
          aria-label={`Versions of ${row.original.name}`}
          onClick={() => setSelectedId(row.original.id)}
        >
          Versions
        </Button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Security policies"
        description="Expected states that assets are compared with. Each version needs the approval of a second person."
      />
      {canSomewhere("policies:manage") && !adding && (
        <Button className="mb-4" onClick={() => setAdding(true)}>
          Add policy
        </Button>
      )}
      {adding && (
        <NewPolicy
          onSaved={() => {
            setAdding(false);
            list.reload();
          }}
          onClose={() => setAdding(false)}
        />
      )}
      <ListControls
        list={list}
        searchLabel="Search name or code"
        filters={[{ name: "status", label: "Status", options: options(["draft", "active", "retired"]) }]}
      />
      <DataTable list={list} columns={columns} empty="No policies match these filters." />
      {selected && <Versions key={selected.id} policy={selected} onChanged={list.reload} />}
    </>
  );
}

function NewPolicy({ onSaved, onClose }: { onSaved: () => void; onClose: () => void }) {
  const { can, sitesWith } = useSession();
  const action = useAction(onSaved);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void action.run(() =>
      api("/security-policies", "POST", {
        code: form.get("code"),
        name: form.get("name"),
        category: form.get("category"),
        description: String(form.get("description")).trim() || null,
        site_id: form.get("site_id") || null,
        ...readRule(form),
      }),
    );
  }

  return (
    <Card aria-label="New policy" className="mb-4">
      <form onSubmit={submit} className="space-y-4 text-sm">
        <h2 className="font-medium">New policy</h2>
        {action.error && <ErrorMessage error={action.error} />}
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="space-y-1">
            <span>Name</span>
            <Input name="name" required maxLength={200} />
          </label>
          <label className="space-y-1">
            <span>Code</span>
            <Input name="code" required pattern="[A-Z0-9][A-Z0-9_\-]{1,99}" title="Capital letters, digits and hyphens" />
          </label>
          <label className="space-y-1">
            <span>Category</span>
            <Input name="category" required maxLength={50} defaultValue="general" />
          </label>
          <label className="space-y-1">
            <span>Applies to</span>
            <Select name="site_id" required={!can("policies:manage")}>
              <option value="">{can("policies:manage") ? "All sites" : "Choose a site"}</option>
              {sitesWith("policies:manage").map((site) => (
                <option key={site.id} value={site.id}>
                  {site.name}
                </option>
              ))}
            </Select>
          </label>
          <label className="space-y-1 sm:col-span-2">
            <span>Description (optional)</span>
            <Input name="description" maxLength={5000} />
          </label>
        </div>
        <RuleFields />
        <div className="flex gap-2">
          <Button type="submit" disabled={action.busy}>
            Save draft
          </Button>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  );
}

function Versions({ policy, onChanged }: { policy: Policy; onChanged: () => void }) {
  const { me, can, canInSite } = useSession();
  const versions = useApi<PolicyVersion[]>(`/policy-versions?policy_id=${policy.id}`);
  const [adding, setAdding] = useState(false);
  const action = useAction(() => {
    setAdding(false);
    versions.reload();
    onChanged();
  });
  const may = (permission: string) =>
    policy.status !== "retired" && (policy.site_id ? canInSite(permission, policy.site_id) : can(permission));
  const hasDraft = versions.data?.some((version) => version.status === "draft");

  return (
    <Card aria-label={`Versions of ${policy.name}`} className="mt-4 space-y-3 text-sm">
      <h2 className="font-medium">{policy.name}</h2>
      {policy.description && <p>{policy.description}</p>}
      {action.error && <ErrorMessage error={action.error} />}
      {versions.error && <ErrorMessage error={versions.error} onRetry={versions.reload} />}
      {!versions.data && !versions.error && <Loading />}
      <ul className="space-y-3">
        {versions.data?.map((version) => (
          <li key={version.id} className="space-y-1 rounded-md border p-3">
            <p className="flex flex-wrap items-center gap-2">
              Version {version.version}
              <Badge tone={version.status === "published" ? "good" : "neutral"}>{label(version.status)}</Badge>
              <LevelBadge value={version.default_severity} />
              {version.published_at && (
                <span className="text-muted-foreground">Published {formatDate(version.published_at)}</span>
              )}
            </p>
            {version.change_summary && <p>{version.change_summary}</p>}
            <pre className="overflow-x-auto rounded bg-muted p-2 text-xs">
              {JSON.stringify({ rule: version.expected_state, applies_to: version.applicability }, null, 2)}
            </pre>
            {version.status === "draft" && may("policies:approve") && (
              <div className="flex flex-wrap items-center gap-2">
                {version.created_by === me.user.id ? (
                  <span className="text-muted-foreground">Somebody else must approve your version.</span>
                ) : (
                  <Button
                    size="sm"
                    disabled={action.busy}
                    onClick={() => action.run(() => api(`/policy-versions/${version.id}/publish`, "POST"))}
                  >
                    Approve and publish
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={action.busy}
                  onClick={() => action.run(() => api(`/policy-versions/${version.id}/reject`, "POST"))}
                >
                  Reject
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
      {may("policies:manage") && versions.data && !hasDraft && !adding && (
        <Button variant="outline" size="sm" onClick={() => setAdding(true)}>
          New version
        </Button>
      )}
      {adding && (
        <form
          className="space-y-3 border-t pt-3"
          onSubmit={(event) => {
            event.preventDefault();
            const body = readRule(new FormData(event.currentTarget));
            void action.run(() => api(`/security-policies/${policy.id}/versions`, "POST", body));
          }}
        >
          <RuleFields />
          <Button type="submit" disabled={action.busy}>
            Save draft
          </Button>
        </form>
      )}
      {may("policies:approve") && (
        <Button
          variant="destructive"
          size="sm"
          disabled={action.busy}
          onClick={() => {
            if (window.confirm("Retire this policy? It is no longer evaluated. Its findings stay open.")) {
              void action.run(() => api(`/security-policies/${policy.id}/retire`, "POST"));
            }
          }}
        >
          Retire policy
        </Button>
      )}
    </Card>
  );
}
