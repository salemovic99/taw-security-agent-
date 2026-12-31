"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useSearchParams } from "next/navigation";
import { useState } from "react";

import { DataTable, useList } from "@/components/data-table";
import { RecordForm, type Field } from "@/components/record-form";
import { useSession } from "@/components/session";
import { HealthBadge } from "@/components/status";
import { Badge, Button, Empty, ErrorMessage, Loading, PageHeader, Select } from "@/components/ui";
import { api, useApi, type Integration, type IntegrationType, type Run } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const FIELDS: Field[] = [
  { name: "name", label: "Name", required: true },
  { name: "sync_interval_minutes", label: "Interval in minutes", type: "number", required: true, min: 5, max: 10080 },
  { name: "is_enabled", label: "Enabled", type: "checkbox" },
];

const RUN_COLUMNS: ColumnDef<Run>[] = [
  { id: "started", header: "Started", cell: ({ row }) => formatDate(row.original.started_at) },
  { id: "integration", header: "Integration", cell: ({ row }) => row.original.integration_name },
  {
    id: "status",
    header: "Result",
    cell: ({ row }) => (
      <Badge
        tone={row.original.status === "succeeded" ? "good" : row.original.status === "failed" ? "off" : "neutral"}
      >
        {label(row.original.status)}
      </Badge>
    ),
  },
  { id: "received", header: "Received", cell: ({ row }) => row.original.records_received ?? "Unknown" },
  { id: "processed", header: "Processed", cell: ({ row }) => row.original.records_processed ?? "Unknown" },
  { id: "rejected", header: "Skipped", cell: ({ row }) => row.original.records_rejected ?? "Unknown" },
  { id: "message", header: "Message", cell: ({ row }) => row.original.error_message ?? "" },
];

export default function IntegrationsPage() {
  const { me, canInSite, sitesWith, siteName } = useSession();
  const address = useSearchParams();
  const [health, setHealth] = useState(address.get("health") ?? "");
  const [siteId, setSiteId] = useState(address.get("site_id") ?? "");
  const selection = new URLSearchParams();
  if (health) selection.set("health", health);
  if (siteId) selection.set("site_id", siteId);
  const integrations = useApi<Integration[]>(`/integrations?${selection}`);
  const types = useApi<IntegrationType[]>("/integration-types");
  const runs = useList<Run>("/integration-runs");
  const [editing, setEditing] = useState<Integration | "new" | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [failure, setFailure] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const editable = sitesWith("integrations:manage");
  const typeLabel = (type: string) => types.data?.find((item) => item.type === type)?.label ?? type;

  function reload() {
    integrations.reload();
    runs.reload();
  }

  async function run(integration: Integration, action: "check" | "sync") {
    setBusy(true);
    setMessage(null);
    setFailure(null);
    try {
      const result = await api<{ message: string }>(`/integrations/${integration.id}/${action}`, "POST");
      setMessage(`${integration.name}: ${result.message}`);
    } catch (reason) {
      setFailure(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Integrations"
        description="Read-only connections to other systems. This version only has mock data."
      />
      <div className="mb-4 flex flex-wrap gap-2">
        {editable.length > 0 && <Button onClick={() => setEditing("new")}>Add integration</Button>}
        <Button variant="outline" onClick={reload}>
          Refresh
        </Button>
        <Select
          aria-label="Filter by state"
          className="w-auto"
          value={health}
          onChange={(event) => setHealth(event.target.value)}
        >
          <option value="">State: any</option>
          {options(["healthy", "partial", "stale", "failing", "pending", "disabled"]).map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Filter by site"
          className="w-auto"
          value={siteId}
          onChange={(event) => setSiteId(event.target.value)}
        >
          <option value="">Site: any</option>
          {me.sites.map((site) => (
            <option key={site.id} value={site.id}>
              {site.name}
            </option>
          ))}
        </Select>
      </div>
      {editing && (
        <RecordForm
          key={editing === "new" ? "new" : editing.id}
          title={editing === "new" ? "New integration" : `Edit ${editing.name}`}
          fields={
            editing === "new"
              ? [
                  {
                    name: "site_id",
                    label: "Site",
                    required: true,
                    options: editable.map((site) => ({ value: site.id, label: site.name })),
                  },
                  {
                    name: "integration_type",
                    label: "Type",
                    required: true,
                    options: (types.data ?? []).map((item) => ({ value: item.type, label: item.label })),
                  },
                  ...FIELDS,
                ]
              : FIELDS
          }
          record={editing === "new" ? undefined : editing}
          path={editing === "new" ? "/integrations" : `/integrations/${editing.id}`}
          onSaved={reload}
          onClose={() => setEditing(null)}
        />
      )}
      {message && (
        <p role="status" className="mb-4 rounded-md border bg-card p-3 text-sm">
          {message}
        </p>
      )}
      {failure && <ErrorMessage error={failure} />}
      {integrations.error && <ErrorMessage error={integrations.error} onRetry={reload} />}
      {!integrations.data && !integrations.error && <Loading />}
      {integrations.data?.length === 0 && <Empty>No integrations match these filters.</Empty>}

      <ul className="grid gap-3 lg:grid-cols-2">
        {integrations.data?.map((item) => (
          <li key={item.id} className="space-y-3 rounded-lg border bg-card p-4 text-sm">
            <div className="flex items-start gap-2">
              <div className="mr-auto">
                <h2 className="font-medium">{item.name}</h2>
                <p className="text-muted-foreground">
                  {typeLabel(item.integration_type)}, {siteName(item.site_id)}
                </p>
              </div>
              <HealthBadge value={item.health} />
            </div>
            <p className="text-muted-foreground">
              Last success: {formatDate(item.last_success_at)}. Every {item.sync_interval_minutes ?? 60} minutes.
            </p>
            <div className="flex flex-wrap gap-2">
              {canInSite("integrations:sync", item.site_id) && (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy || !item.is_enabled}
                    aria-label={`Synchronize ${item.name}`}
                    onClick={() => run(item, "sync")}
                  >
                    Synchronize
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    aria-label={`Check ${item.name}`}
                    onClick={() => run(item, "check")}
                  >
                    Check connection
                  </Button>
                </>
              )}
              {canInSite("integrations:manage", item.site_id) && (
                <Button size="sm" variant="ghost" aria-label={`Edit ${item.name}`} onClick={() => setEditing(item)}>
                  Edit
                </Button>
              )}
            </div>
          </li>
        ))}
      </ul>

      <h2 className="mb-3 mt-8 font-semibold">History</h2>
      <DataTable list={runs} columns={RUN_COLUMNS} empty="Nothing has been synchronized yet." />
    </>
  );
}
