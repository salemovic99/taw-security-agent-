"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { FreshnessBadge } from "@/components/status";
import { Badge, PageHeader } from "@/components/ui";
import type { Compliance } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function CompliancePage() {
  const { me, siteName } = useSession();
  const list = useList<Compliance>("/endpoint-compliance", undefined, { fromUrl: true });
  const columns: ColumnDef<Compliance>[] = [
    {
      id: "asset",
      header: "Asset",
      cell: ({ row }) => (
        <Link href={`/assets/${row.original.asset_id}`} className="text-primary hover:underline">
          {row.original.asset_name}
        </Link>
      ),
    },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    { id: "source", header: "Source", cell: ({ row }) => row.original.source_name },
    {
      id: "status",
      header: "Compliance",
      cell: ({ row }) => {
        const value = row.original.compliance_status;
        return (
          <Badge tone={value === "compliant" ? "good" : value === "noncompliant" ? "off" : "neutral"}>{label(value)}</Badge>
        );
      },
    },
    { id: "protection", header: "Protection", cell: ({ row }) => label(row.original.protection_status) },
    { id: "firewall", header: "Firewall", cell: ({ row }) => label(row.original.firewall_status) },
    { id: "encryption", header: "Encryption", cell: ({ row }) => label(row.original.encryption_status) },
    { id: "updates", header: "Updates", cell: ({ row }) => label(row.original.update_status) },
    { id: "seen", header: "Reported", cell: ({ row }) => formatDate(row.original.observed_at) },
    {
      id: "data",
      header: "Data",
      cell: ({ row }) => <FreshnessBadge value={row.original.freshness} since={row.original.observed_at} />,
    },
  ];

  return (
    <>
      <PageHeader title="Endpoint compliance" description="The latest report of each source for each device." />
      <ListControls
        list={list}
        searchLabel="Search asset"
        filters={[
          {
            name: "compliance_status",
            label: "Compliance",
            options: options(["compliant", "noncompliant", "unknown"]),
          },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No reports match these filters." />
    </>
  );
}
