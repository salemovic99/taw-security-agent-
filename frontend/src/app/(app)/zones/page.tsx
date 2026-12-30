"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { Download } from "lucide-react";
import { useState } from "react";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { RecordForm, type Field } from "@/components/record-form";
import { useSession } from "@/components/session";
import { Badge, Button, PageHeader } from "@/components/ui";
import type { Zone } from "@/lib/api";
import { label, options, ZONE_TYPES } from "@/lib/labels";

const FIELDS: Field[] = [
  { name: "name", label: "Name", required: true, maxLength: 100 },
  { name: "zone_type", label: "Type", required: true, options: options(ZONE_TYPES) },
  { name: "vlan_id", label: "VLAN", type: "number", min: 1, max: 4094 },
  { name: "subnet", label: "Subnet", placeholder: "198.51.100.0/24" },
  { name: "gateway", label: "Gateway", placeholder: "198.51.100.1" },
  { name: "trust_level", label: "Trust level", options: options(["trusted", "restricted", "untrusted"]) },
  { name: "purpose", label: "Purpose", maxLength: 2000 },
];

export default function ZonesPage() {
  const { me, canInSite, sitesWith, siteName } = useSession();
  const list = useList<Zone>("/network-zones", "name");
  const [editing, setEditing] = useState<Zone | "new" | null>(null);
  const toOptions = (sites: typeof me.sites) => sites.map((site) => ({ value: site.id, label: site.name }));
  const editable = sitesWith("network_zones:manage");

  const columns: ColumnDef<Zone>[] = [
    { id: "name", header: "Name", enableSorting: true, cell: ({ row }) => row.original.name },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    { id: "zone_type", header: "Type", enableSorting: true, cell: ({ row }) => label(row.original.zone_type) },
    { id: "vlan_id", header: "VLAN", enableSorting: true, cell: ({ row }) => row.original.vlan_id ?? "None" },
    { id: "subnet", header: "Subnet", cell: ({ row }) => row.original.subnet ?? "Not set" },
    { id: "trust", header: "Trust level", cell: ({ row }) => label(row.original.trust_level) },
    {
      id: "status",
      header: "Status",
      cell: ({ row }) => (
        <Badge tone={row.original.status === "active" ? "good" : "neutral"}>{label(row.original.status)}</Badge>
      ),
    },
    {
      id: "edit",
      header: "",
      cell: ({ row }) =>
        canInSite("network_zones:manage", row.original.site_id) && (
          <Button
            variant="outline"
            size="sm"
            aria-label={`Edit ${row.original.name}`}
            onClick={() => setEditing(row.original)}
          >
            Edit
          </Button>
        ),
    },
  ];

  return (
    <>
      <PageHeader title="Network zones" description="VLANs and logical zones. Devices are placed by their IP address." />
      <div className="mb-4 flex gap-2">
        {editable.length > 0 && <Button onClick={() => setEditing("new")}>Add zone</Button>}
        <Button variant="outline" onClick={() => window.location.assign(list.exportUrl)}>
          <Download aria-hidden /> Export CSV
        </Button>
      </div>
      {editing && (
        <RecordForm
          key={editing === "new" ? "new" : editing.id}
          title={editing === "new" ? "New zone" : `Edit ${editing.name}`}
          fields={
            editing === "new"
              ? [{ name: "site_id", label: "Site", required: true, options: toOptions(editable) }, ...FIELDS]
              : [...FIELDS, { name: "status", label: "Status", required: true, options: options(["active", "retired"]) }]
          }
          record={editing === "new" ? undefined : editing}
          path={editing === "new" ? "/network-zones" : `/network-zones/${editing.id}`}
          onSaved={list.reload}
          onClose={() => setEditing(null)}
        />
      )}
      <ListControls
        list={list}
        searchLabel="Search by name, subnet or purpose"
        filters={[
          { name: "site_id", label: "Site", options: toOptions(me.sites) },
          { name: "zone_type", label: "Type", options: options(ZONE_TYPES) },
          { name: "status", label: "Status", options: options(["active", "retired"]) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No zones match these filters." />
    </>
  );
}
