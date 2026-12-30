"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Card, ErrorMessage, Loading, PageHeader } from "@/components/ui";
import { useApi, type Finding } from "@/lib/api";
import { label, options, RISK_LEVELS } from "@/lib/labels";

type Scoring = {
  version: number;
  factor_weights: Record<string, number>;
  severity_thresholds: Record<string, number>;
};

export default function RiskPage() {
  const { me, siteName } = useSession();
  const scoring = useApi<Scoring>("/risk-scoring");
  const list = useList<Finding>("/findings", "risk_score", { desc: true, filters: { status: "open" } });
  const columns: ColumnDef<Finding>[] = [
    {
      id: "risk_score",
      header: "Score",
      enableSorting: true,
      cell: ({ row }) => row.original.risk_score ?? "No score",
    },
    {
      id: "level",
      header: "Level",
      cell: ({ row }) => <LevelBadge value={row.original.risk_level} provisional={row.original.risk_is_provisional} />,
    },
    {
      id: "title",
      header: "Finding",
      enableSorting: true,
      cell: ({ row }) => (
        <Link href={`/findings/${row.original.id}`} className="text-primary hover:underline">
          {row.original.title}
        </Link>
      ),
    },
    { id: "asset", header: "Asset", cell: ({ row }) => row.original.asset_name ?? "None" },
    { id: "site", header: "Site", cell: ({ row }) => siteName(row.original.site_id) },
    { id: "status", header: "Status", cell: ({ row }) => label(row.original.status) },
  ];

  return (
    <>
      <PageHeader
        title="Risk management"
        description="Scores follow a fixed formula. A provisional score has missing evidence and is never shown as low."
      />
      {scoring.error && <ErrorMessage error={scoring.error} onRetry={scoring.reload} />}
      {!scoring.data && !scoring.error && <Loading />}
      {scoring.data && (
        <Card aria-label="Scoring" className="mb-4 grid gap-4 text-sm sm:grid-cols-2">
          <Numbers title={`Weights (version ${scoring.data.version})`} values={scoring.data.factor_weights} unit="%" />
          <Numbers title="Lowest score of each level" values={scoring.data.severity_thresholds} />
        </Card>
      )}
      <ListControls
        list={list}
        searchLabel="Search title, code or asset"
        filters={[
          { name: "risk_level", label: "Level", options: options(RISK_LEVELS) },
          { name: "site_id", label: "Site", options: me.sites.map((site) => ({ value: site.id, label: site.name })) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No open findings match these filters." />
    </>
  );
}

function Numbers({ title, values, unit = "" }: { title: string; values: Record<string, number>; unit?: string }) {
  return (
    <div>
      <h2 className="mb-1 font-medium">{title}</h2>
      <dl className="grid grid-cols-2 gap-1">
        {Object.entries(values)
          .sort(([, a], [, b]) => b - a)
          .map(([name, value]) => (
            <div key={name} className="contents">
              <dt className="text-muted-foreground">{label(name)}</dt>
              <dd>
                {value}
                {unit}
              </dd>
            </div>
          ))}
      </dl>
    </div>
  );
}
