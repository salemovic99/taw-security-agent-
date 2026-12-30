"use client";

import { useState } from "react";

import { RecordForm, type Field } from "@/components/record-form";
import { useSession } from "@/components/session";
import { Badge, Button, Empty, ErrorMessage, Loading, PageHeader } from "@/components/ui";
import { useApi, type SiteDetail } from "@/lib/api";
import { label, options } from "@/lib/labels";

const COMMON: Field[] = [
  { name: "name", label: "Name", required: true },
  {
    name: "site_type",
    label: "Type",
    required: true,
    options: options(["headquarters", "restaurant", "warehouse", "other"]),
  },
  { name: "address", label: "Address", maxLength: 2000 },
  { name: "timezone", label: "Time zone", required: true, placeholder: "Asia/Riyadh" },
];
const CODE: Field = {
  name: "code",
  label: "Code",
  required: true,
  pattern: "[A-Z0-9][A-Z0-9_\\-]{0,29}",
  hint: "Capital letters and digits. Cannot be changed later.",
  placeholder: "BR01",
};
const STATUS: Field = {
  name: "status",
  label: "Status",
  required: true,
  options: options(["active", "inactive"]),
  hint: "Inactive sites are not synchronized, and roles for them have no effect.",
};

export default function SitesPage() {
  const { can, refresh } = useSession();
  const sites = useApi<SiteDetail[]>("/sites");
  const [editing, setEditing] = useState<SiteDetail | "new" | null>(null);
  const manage = can("sites:manage");

  return (
    <>
      <PageHeader title="Sites" description="Headquarters and restaurant branches." />
      {manage && !editing && (
        <Button className="mb-4" onClick={() => setEditing("new")}>
          Add site
        </Button>
      )}
      {editing && (
        <RecordForm
          key={editing === "new" ? "new" : editing.id}
          title={editing === "new" ? "New site" : `Edit ${editing.name}`}
          fields={editing === "new" ? [CODE, ...COMMON] : [...COMMON, STATUS]}
          record={editing === "new" ? undefined : editing}
          path={editing === "new" ? "/sites" : `/sites/${editing.id}`}
          onSaved={() => {
            sites.reload();
            refresh(); // the site lists on other pages come from the session
          }}
          onClose={() => setEditing(null)}
        />
      )}
      {sites.error && <ErrorMessage error={sites.error} onRetry={sites.reload} />}
      {!sites.data && !sites.error && <Loading />}
      {sites.data?.length === 0 && <Empty>No sites.</Empty>}
      <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {sites.data?.map((site) => (
          <li key={site.id} className="space-y-2 rounded-lg border bg-card p-4 text-sm">
            <div className="flex items-start gap-2">
              <h2 className="mr-auto font-medium">{site.name}</h2>
              <Badge tone={site.status === "active" ? "good" : "off"}>{label(site.status)}</Badge>
            </div>
            <p className="text-muted-foreground">
              {site.code}, {label(site.site_type).toLowerCase()}
              {site.address && <span className="block">{site.address}</span>}
            </p>
            {manage && (
              <Button variant="outline" size="sm" aria-label={`Edit ${site.name}`} onClick={() => setEditing(site)}>
                Edit
              </Button>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}
