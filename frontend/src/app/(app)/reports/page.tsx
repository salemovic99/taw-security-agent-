"use client";

import type { ColumnDef } from "@tanstack/react-table";
import type { FormEvent } from "react";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Badge, Button, Card, ErrorMessage, Input, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, usePolling, type Report, type ReportType } from "@/lib/api";
import { label } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const isUnfinished = (report: Report) => report.status === "queued" || report.status === "running";

export default function ReportsPage() {
  const { me, siteName, canSomewhere } = useSession();
  const list = useList<Report>("/reports");
  const types = useApi<ReportType[]>("/report-types");
  usePolling(list.data?.items.some(isUnfinished) ?? false, list.reload);

  const columns: ColumnDef<Report>[] = [
    { id: "title", header: "Report", cell: ({ row }) => row.original.report_title },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    {
      id: "period",
      header: "Period",
      cell: ({ row }) => `${formatDate(row.original.period_start)} to ${formatDate(row.original.period_end)}`,
    },
    { id: "person", header: "Requested by", cell: ({ row }) => row.original.requested_by_name ?? "Unknown" },
    {
      id: "status",
      header: "Status",
      cell: ({ row: { original: report } }) => (
        <Badge tone={report.status === "completed" ? "good" : report.status === "failed" ? "off" : "neutral"}>
          {label(report.status)}
        </Badge>
      ),
    },
    {
      id: "files",
      header: "Files",
      cell: ({ row: { original: report } }) =>
        report.status === "completed" && (
          <span className="flex gap-3">
            {["pdf", "csv"].map((format) => (
              <a
                key={format}
                href={`/api/v1/reports/${report.id}/${format}`}
                download
                aria-label={`Download ${report.report_title} as ${format.toUpperCase()}`}
                className="text-primary hover:underline"
              >
                {format.toUpperCase()}
              </a>
            ))}
          </span>
        ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Reports"
        description="Each report states its scope, coverage, data age and known limitations. PDF is for reading, CSV has all rows."
      />
      {types.error && <ErrorMessage error={types.error} onRetry={types.reload} />}
      {canSomewhere("reports:generate") && types.data && <NewReport types={types.data} onCreated={list.reload} />}
      <ListControls
        list={list}
        filters={[
          {
            name: "report_type",
            label: "Report",
            options: (types.data ?? []).map((item) => ({ value: item.type, label: item.title })),
          },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No reports match these filters." />
    </>
  );
}

function NewReport({ types, onCreated }: { types: ReportType[]; onCreated: () => void }) {
  const { sitesWith } = useSession();
  const action = useAction(onCreated);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const days = String(form.get("days"));
    void action.run(() =>
      api("/reports", "POST", {
        site_id: form.get("site_id"),
        report_type: form.get("report_type"),
        days: days ? Number(days) : null,
      }),
    );
  }

  return (
    <Card aria-label="New report" className="mb-4 text-sm">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <label className="space-y-1">
          <span>Report</span>
          <Select name="report_type" required>
            {types.map((item) => (
              <option key={item.type} value={item.type}>
                {item.title}
              </option>
            ))}
          </Select>
        </label>
        <label className="space-y-1">
          <span>Site</span>
          <Select name="site_id" required>
            {sitesWith("reports:generate").map((site) => (
              <option key={site.id} value={site.id}>
                {site.name}
              </option>
            ))}
          </Select>
        </label>
        <label className="space-y-1">
          <span>Days to look back (optional)</span>
          <Input name="days" type="number" min={1} max={366} placeholder="Usual period" />
        </label>
        <Button type="submit" disabled={action.busy}>
          Create report
        </Button>
      </form>
      {action.error && (
        <div className="mt-3">
          <ErrorMessage error={action.error} />
        </div>
      )}
    </Card>
  );
}
