"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Badge, Button, ErrorMessage, PageHeader } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, type Match } from "@/lib/api";
import { label, options, SEVERITIES } from "@/lib/labels";

const STATUSES = ["candidate", "confirmed", "rejected", "insufficient_evidence"];

export default function VulnerabilitiesPage() {
  const { me, canInSite, siteName } = useSession();
  const list = useList<Match>("/vulnerability-matches", undefined, { fromUrl: true });
  const action = useAction(list.reload);

  const columns: ColumnDef<Match>[] = [
    {
      id: "advisory",
      header: "Advisory",
      cell: ({ row: { original: item } }) => (
        <>
          <span className="font-medium">{item.advisory.title}</span>
          <span className="block text-xs text-muted-foreground">
            {item.advisory.reference_url?.startsWith("https://") ? (
              <a href={item.advisory.reference_url} target="_blank" rel="noreferrer" className="hover:underline">
                {item.advisory.advisory_identifier}
              </a>
            ) : (
              item.advisory.advisory_identifier
            )}
          </span>
          {item.advisory.remediation_summary && <span className="block">{item.advisory.remediation_summary}</span>}
        </>
      ),
    },
    {
      id: "severity",
      header: "Severity",
      cell: ({ row: { original: item } }) => (
        <>
          <LevelBadge value={item.advisory.severity} />
          {item.advisory.cvss_score !== null && <span className="ml-2">CVSS {item.advisory.cvss_score}</span>}
        </>
      ),
    },
    {
      id: "asset",
      header: "Asset",
      cell: ({ row: { original: item } }) => (
        <>
          <Link href={`/assets/${item.asset_id}`} className="text-primary hover:underline">
            {item.asset_name}
          </Link>
          <span className="block text-xs text-muted-foreground">{siteName(item.site_id)}</span>
        </>
      ),
    },
    { id: "reason", header: "Reason", cell: ({ row }) => row.original.matching_reason },
    {
      id: "status",
      header: "Status",
      cell: ({ row }) => (
        <Badge tone={row.original.match_status === "confirmed" ? "off" : "neutral"}>{label(row.original.match_status)}</Badge>
      ),
    },
    {
      id: "actions",
      header: "",
      cell: ({ row: { original: item } }) => {
        if (!canInSite("vulnerabilities:review", item.site_id)) return null;
        const review = (match_status: string) =>
          action.run(() => api(`/vulnerability-matches/${item.id}`, "PATCH", { match_status }));
        const what = `${item.advisory.advisory_identifier} on ${item.asset_name}`;
        return (
          <span className="flex gap-2">
            {item.match_status !== "confirmed" && (
              <Button size="sm" variant="outline" disabled={action.busy} aria-label={`Confirm ${what}`} onClick={() => review("confirmed")}>
                Confirm
              </Button>
            )}
            {item.match_status !== "rejected" && item.match_status !== "confirmed" && (
              <Button size="sm" variant="outline" disabled={action.busy} aria-label={`Reject ${what}`} onClick={() => review("rejected")}>
                Reject
              </Button>
            )}
          </span>
        );
      },
    },
  ];

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Advisories that match installed versions. A candidate becomes a finding when somebody confirms it."
      />
      {action.error && <ErrorMessage error={action.error} />}
      <ListControls
        list={list}
        searchLabel="Search advisory or asset"
        filters={[
          { name: "match_status", label: "Status", options: [{ value: "not_rejected", label: "All except rejected" }, ...options(STATUSES)] },
          { name: "severity", label: "Severity", options: options(SEVERITIES) },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No matches for these filters." />
    </>
  );
}
