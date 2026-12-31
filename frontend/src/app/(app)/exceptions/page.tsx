"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Button, ErrorMessage, PageHeader } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, type RiskException } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function ExceptionsPage() {
  const { me, canInSite } = useSession();
  const list = useList<RiskException>("/risk-exceptions", undefined, { fromUrl: true });
  const action = useAction(list.reload);

  function decide(item: RiskException, decision: "approved" | "rejected" | "revoked") {
    const reason = window.prompt(`Reason (at least 5 characters). The exception will be ${decision}.`);
    if (reason) void action.run(() => api(`/risk-exceptions/${item.id}/decision`, "POST", { decision, reason }));
  }

  const columns: ColumnDef<RiskException>[] = [
    {
      id: "finding",
      header: "Finding",
      cell: ({ row }) => (
        <Link href={`/findings/${row.original.finding_id}`} className="font-medium text-primary hover:underline">
          {row.original.finding_title}
        </Link>
      ),
    },
    { id: "justification", header: "Justification", cell: ({ row }) => row.original.justification },
    { id: "controls", header: "Compensating controls", cell: ({ row }) => row.original.compensating_controls ?? "None" },
    { id: "requester", header: "Requested by", cell: ({ row }) => row.original.requested_by_name ?? "Unknown" },
    { id: "status", header: "Status", cell: ({ row }) => label(row.original.status) },
    { id: "expires", header: "Ends", cell: ({ row }) => formatDate(row.original.expires_at) },
    {
      id: "actions",
      header: "",
      cell: ({ row }) => {
        const item = row.original;
        if (!canInSite("risk_exceptions:approve", item.site_id)) return null;
        const button = (text: string, decision: "approved" | "rejected" | "revoked") => (
          <Button
            size="sm"
            variant="outline"
            disabled={action.busy}
            aria-label={`${text}: ${item.finding_title}`}
            onClick={() => decide(item, decision)}
          >
            {text}
          </Button>
        );
        if (item.status === "approved") return button("Revoke", "revoked");
        if (item.status !== "requested") return null;
        if (item.requested_by === me.user.id) return "Somebody else must decide";
        return (
          <span className="flex gap-2">
            {button("Approve", "approved")}
            {button("Reject", "rejected")}
          </span>
        );
      },
    },
  ];

  return (
    <>
      <PageHeader title="Risk exceptions" description="Accepted risks end automatically. The finding is then reopened." />
      {action.error && <ErrorMessage error={action.error} />}
      <ListControls
        list={list}
        filters={[
          {
            name: "status",
            label: "Status",
            options: options(["requested", "approved", "rejected", "expired", "revoked"]),
          },
          { name: "ending_soon", label: "End", options: [{ value: "true", label: "Within 30 days" }] },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No exceptions match these filters." />
    </>
  );
}
