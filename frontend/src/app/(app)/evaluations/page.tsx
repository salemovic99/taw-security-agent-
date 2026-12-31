"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";
import { useState } from "react";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Badge, Button, ErrorMessage, PageHeader } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, type Evaluation } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

export default function EvaluationsPage() {
  const { me, sitesWith, siteName } = useSession();
  const list = useList<Evaluation>("/security-evaluations", undefined, { fromUrl: true });
  const [message, setMessage] = useState<string | null>(null);
  const action = useAction(() => setMessage("The evaluation was requested. Refresh the list in a moment."));
  const columns: ColumnDef<Evaluation>[] = [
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
    { id: "policy", header: "Policy", cell: ({ row }) => `${row.original.policy_name} (v${row.original.policy_version})` },
    {
      id: "result",
      header: "Result",
      cell: ({ row }) => (
        <Badge tone={row.original.result === "pass" ? "good" : row.original.result === "fail" ? "off" : "neutral"}>
          {label(row.original.result)}
        </Badge>
      ),
    },
    { id: "message", header: "Reason", cell: ({ row }) => row.original.evaluation_message },
    { id: "time", header: "Evaluated", cell: ({ row }) => formatDate(row.original.evaluated_at) },
  ];

  return (
    <>
      <PageHeader
        title="Security evaluations"
        description="Current result of each policy for each asset. Unknown means that information is missing or too old."
      />
      <div className="mb-4 flex flex-wrap gap-2">
        {sitesWith("evaluations:run").map((site) => (
          <Button
            key={site.id}
            variant="outline"
            disabled={action.busy}
            onClick={() => action.run(() => api("/security-evaluations/run", "POST", { site_id: site.id }))}
          >
            Evaluate {site.name}
          </Button>
        ))}
        <Button variant="outline" onClick={list.reload}>
          Refresh
        </Button>
      </div>
      {action.error && <ErrorMessage error={action.error} />}
      {message && (
        <p role="status" className="mb-3 text-sm">
          {message}
        </p>
      )}
      <ListControls
        list={list}
        searchLabel="Search asset or policy"
        filters={[
          { name: "result", label: "Result", options: options(["fail", "unknown", "pass", "not_applicable"]) },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No evaluations match these filters." />
    </>
  );
}
