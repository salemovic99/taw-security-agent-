"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Button, PageHeader } from "@/components/ui";
import type { Finding } from "@/lib/api";
import { ASSET_TYPES, FINDING_STATUSES, label, options, RISK_LEVELS, SEVERITIES } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function FindingsPage() {
  const { me, siteName } = useSession();
  const list = useList<Finding>("/findings", "risk_score", {
    desc: true,
    filters: { status: "open" },
    fromUrl: true,
  });

  const columns: ColumnDef<Finding>[] = [
    {
      id: "title",
      header: "Finding",
      enableSorting: true,
      cell: ({ row }) => (
        <>
          <Link href={`/findings/${row.original.id}`} className="font-medium text-primary hover:underline">
            {row.original.title}
          </Link>
          <span className="block text-xs text-muted-foreground">{row.original.finding_code}</span>
        </>
      ),
    },
    { id: "asset", header: "Asset", cell: ({ row }) => row.original.asset_name ?? "None" },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    {
      id: "severity",
      header: "Severity",
      enableSorting: true,
      cell: ({ row }) => <LevelBadge value={row.original.severity} />,
    },
    {
      id: "risk_score",
      header: "Risk",
      enableSorting: true,
      cell: ({ row }) => (
        <>
          {row.original.risk_score !== null && <span className="mr-2">{row.original.risk_score}</span>}
          <LevelBadge value={row.original.risk_level} provisional={row.original.risk_is_provisional} />
        </>
      ),
    },
    { id: "status", header: "Status", cell: ({ row }) => label(row.original.status) },
    {
      id: "last_seen_at",
      header: "Last detected",
      enableSorting: true,
      cell: ({ row }) => formatDate(row.original.last_seen_at),
    },
    {
      id: "due_at",
      header: "Due",
      enableSorting: true,
      cell: ({ row }) => (row.original.due_at ? formatDate(row.original.due_at) : "Not set"),
    },
  ];

  return (
    <>
      <PageHeader title="Security findings" description="Problems found by policies and confirmed vulnerabilities." />
      <Button variant="outline" className="mb-4" onClick={() => window.location.assign(list.exportUrl)}>
        <Download aria-hidden /> Export CSV
      </Button>
      <ListControls
        list={list}
        searchLabel="Search title, code or asset"
        filters={[
          { name: "status", label: "Status", options: [{ value: "open", label: "All open" }, ...options(FINDING_STATUSES)] },
          { name: "severity", label: "Severity", options: options(SEVERITIES) },
          { name: "risk_level", label: "Risk", options: options(RISK_LEVELS) },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
          { name: "asset_type", label: "Asset type", options: options(ASSET_TYPES) },
          { name: "overdue", label: "Due date", options: [{ value: "true", label: "Overdue" }] },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No findings match these filters." />
    </>
  );
}
