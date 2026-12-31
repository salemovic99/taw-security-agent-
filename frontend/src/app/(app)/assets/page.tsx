"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { MANAGED_FIELDS, TECHNICAL_FIELDS } from "@/app/(app)/assets/fields";
import { DataTable, ListControls, useList } from "@/components/data-table";
import { RecordForm } from "@/components/record-form";
import { useSession } from "@/components/session";
import { FreshnessBadge } from "@/components/status";
import { Button, PageHeader } from "@/components/ui";
import type { Asset } from "@/lib/api";
import { ASSET_TYPES, label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function AssetsPage() {
  const { me, sitesWith, siteName } = useSession();
  const list = useList<Asset>("/assets", "display_name", { fromUrl: true });
  const [adding, setAdding] = useState(false);
  const toOptions = (sites: typeof me.sites) => sites.map((site) => ({ value: site.id, label: site.name }));
  const editable = sitesWith("assets:manage");

  const columns: ColumnDef<Asset>[] = [
    {
      id: "display_name",
      header: "Name",
      enableSorting: true,
      cell: ({ row }) => (
        <Link href={`/assets/${row.original.id}`} className="font-medium text-primary hover:underline">
          {row.original.display_name}
        </Link>
      ),
    },
    { id: "asset_type", header: "Type", enableSorting: true, cell: ({ row }) => label(row.original.asset_type) },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    { id: "zone", header: "Zone", cell: ({ row }) => row.original.zone_name ?? "Unknown" },
    { id: "primary_ip", header: "IP address", enableSorting: true, cell: ({ row }) => row.original.primary_ip ?? "Unknown" },
    {
      id: "criticality",
      header: "Criticality",
      enableSorting: true,
      cell: ({ row }) => row.original.criticality ?? "Not rated",
    },
    { id: "managed", header: "Management", cell: ({ row }) => label(row.original.management_status) },
    {
      id: "last_seen_at",
      header: "Last seen",
      enableSorting: true,
      cell: ({ row }) => formatDate(row.original.last_seen_at),
    },
    {
      id: "freshness",
      header: "Data",
      cell: ({ row }) => <FreshnessBadge value={row.original.freshness} since={row.original.last_seen_at} />,
    },
  ];

  return (
    <>
      <PageHeader title="Asset inventory" description="Devices reported by integrations or added by hand." />
      <div className="mb-4 flex gap-2">
        {editable.length > 0 && <Button onClick={() => setAdding(true)}>Add asset</Button>}
        <Button variant="outline" onClick={() => window.location.assign(list.exportUrl)}>
          <Download aria-hidden /> Export CSV
        </Button>
      </div>
      {adding && (
        <RecordForm
          title="New asset"
          fields={[
            { name: "site_id", label: "Site", required: true, options: toOptions(editable) },
            ...MANAGED_FIELDS,
            ...TECHNICAL_FIELDS,
          ]}
          path="/assets"
          onSaved={list.reload}
          onClose={() => setAdding(false)}
        />
      )}
      <ListControls
        list={list}
        searchLabel="Search name, IP, MAC, serial"
        filters={[
          { name: "site_id", label: "Site", options: toOptions(me.sites) },
          { name: "asset_type", label: "Type", options: options(ASSET_TYPES) },
          { name: "management_status", label: "Management", options: options(["managed", "unmanaged", "unknown"]) },
          {
            name: "freshness",
            label: "Data",
            options: [
              { value: "current", label: "Current" },
              { value: "stale", label: "Stale" },
              { value: "unknown", label: "Never confirmed" },
            ],
          },
          { name: "in_use", label: "Lifecycle", options: [{ value: "true", label: "In use" }] },
          {
            name: "assessed",
            label: "Policies",
            options: [
              { value: "true", label: "Assessed" },
              { value: "false", label: "No clear result" },
            ],
          },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No assets match these filters." />
    </>
  );
}
