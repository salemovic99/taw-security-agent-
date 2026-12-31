"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Badge, Button, Input, PageHeader } from "@/components/ui";
import type { AuditRecord } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const DAY = 24 * 60 * 60 * 1000;
/** A day in Riyadh, as the API expects it. */
const startOf = (date: string, days = 0) =>
  date ? new Date(new Date(`${date}T00:00:00+03:00`).getTime() + days * DAY).toISOString() : "";

export default function AuditPage() {
  const { me, siteName } = useSession();
  const list = useList<AuditRecord>("/audit-logs");
  // The two dates have their own fields below.
  const shown = Object.fromEntries(Object.entries(list.filters).filter(([name]) => !name.startsWith("occurred_")));

  const columns: ColumnDef<AuditRecord>[] = [
    { id: "time", header: "Time", cell: ({ row }) => formatDate(row.original.occurred_at) },
    {
      id: "actor",
      header: "Person",
      cell: ({ row }) => row.original.actor_name ?? (row.original.actor_id ? "Unnamed user" : "System"),
    },
    { id: "action", header: "Action", cell: ({ row }) => <code className="text-xs">{row.original.action}</code> },
    {
      id: "result",
      header: "Result",
      cell: ({ row }) => (
        <Badge tone={row.original.result === "success" ? "neutral" : "off"}>{label(row.original.result)}</Badge>
      ),
    },
    {
      id: "site",
      header: "Site",
      cell: ({ row }) => (row.original.site_id ? siteName(row.original.site_id) : "Organization"),
    },
    {
      id: "details",
      header: "Details",
      cell: ({ row: { original: item } }) => (
        <details>
          <summary className="cursor-pointer">{item.resource_type ? label(item.resource_type) : "Show"}</summary>
          <pre className="mt-2 max-w-xl whitespace-pre-wrap break-all rounded bg-muted p-2 text-xs">
            {JSON.stringify(
              {
                resource_id: item.resource_id,
                before: item.previous_values,
                after: item.new_values,
                source_ip: item.source_ip,
                correlation_id: item.correlation_id,
              },
              null,
              2,
            )}
          </pre>
        </details>
      ),
    },
  ];

  return (
    <>
      <PageHeader title="Audit log" description="Who did what, and when. Records cannot be changed or deleted here." />
      <Button variant="outline" className="mb-4" onClick={() => window.location.assign(list.exportUrl)}>
        <Download aria-hidden /> Export CSV
      </Button>
      <div className="mb-3 flex flex-wrap gap-3 text-sm">
        <label className="flex items-center gap-2">
          From
          <Input
            type="date"
            className="w-auto"
            onChange={(event) => list.setFilter("occurred_from", startOf(event.target.value))}
          />
        </label>
        <label className="flex items-center gap-2">
          Until
          <Input
            type="date"
            className="w-auto"
            onChange={(event) => list.setFilter("occurred_before", startOf(event.target.value, 1))}
          />
        </label>
      </div>
      <ListControls
        list={{ ...list, filters: shown }}
        searchLabel="Search action, person or reference"
        filters={[
          { name: "result", label: "Result", options: options(["success", "failure", "denied"]) },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No records match these filters." />
    </>
  );
}
