"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";

import { MyAccess } from "@/components/my-access";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { TrendChart } from "@/components/trend-chart";
import { Button, Card, Empty, ErrorMessage, Loading, PageHeader, Select } from "@/components/ui";
import { useApi, type Dashboard, type Metric } from "@/lib/api";
import { label } from "@/lib/labels";
import { metricHref } from "@/lib/links";
import { formatDate } from "@/lib/utils";

const KEYS: Record<string, string> = {
  total: "Assets in use",
  unknown: "Unknown",
  not_assessed: "No clear result",
  current: "Recently confirmed",
  stale: "Stale",
  pass: "Pass",
  fail: "Fail",
  noncompliant: "Not compliant",
  to_review: "Vulnerabilities to review",
  ending_soon: "End within 30 days",
};
const text = (key: string) => KEYS[key] ?? label(key);

export default function OverviewPage() {
  const { me } = useSession();
  const hasAccess = me.organization_permissions.length > 0 || me.site_permissions.length > 0;
  return hasAccess ? <Overview /> : <MyAccess />;
}

function Overview() {
  const { me, siteName } = useSession();
  const [siteId, setSiteId] = useState("");
  const { data, error, loading, reload } = useApi<Dashboard>(`/dashboard${siteId ? `?site_id=${siteId}` : ""}`);
  const group = (name: string) => data?.metrics.filter((metric) => metric.group === name) ?? [];
  const one = (name: string, key: string) => group(name).find((metric) => metric.key === key);
  const trend = group("vulnerability_trend");

  return (
    <>
      <PageHeader title="Security overview" description="Every number opens the records that it counts." />
      <div className="mb-4 flex flex-wrap items-center gap-2 text-sm">
        <Select aria-label="Site" className="w-auto" value={siteId} onChange={(event) => setSiteId(event.target.value)}>
          <option value="">All my sites</option>
          {me.sites.map((site) => (
            <option key={site.id} value={site.id}>
              {site.name}
            </option>
          ))}
        </Select>
        <Button variant="outline" disabled={loading} onClick={reload}>
          Refresh
        </Button>
        {data && (
          <span className="text-muted-foreground">
            As of {formatDate(data.generated_at)}. Data older than {data.stale_after_hours} hours is stale.
          </span>
        )}
      </div>
      {error && <ErrorMessage error={error} onRetry={reload} />}
      {!data && !error && <Loading />}
      {data?.metrics.length === 0 && <Empty>Your role has no numbers on this page. Use the menu.</Empty>}

      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <Tile name="Open findings" metric={one("findings", "open")} />
        <Tile name="Critical findings" metric={one("findings_by_severity", "critical")} />
        <Tile name="Overdue findings" metric={one("findings", "overdue")} />
        <Tile name="Overdue tasks" metric={one("remediation", "overdue")} />
        <Tile name="Vulnerabilities to review" metric={one("vulnerabilities", "to_review")} />
        <Tile name="Failing integrations" metric={one("integrations", "failing")} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <Bars title="Open findings by severity" metrics={group("findings_by_severity")} />
        <Bars title="Open findings by site" metrics={group("findings_by_site")} name={siteName} />
        <Bars title="Open findings by asset type" metrics={group("findings_by_asset_type")} />
        <Bars title="Devices" metrics={group("assets")} />
        <Bars title="Inventory coverage" metrics={group("inventory_coverage")} good="current" />
        <Bars title="Assessment coverage" metrics={group("assessment_coverage")} good="assessed" />
        <Bars title="Computer compliance" metrics={group("endpoint_compliance")} good="compliant" />
        <Bars title="Network policy results" metrics={group("network_compliance")} good="pass" />
        <Bars title="Remediation" metrics={group("remediation")} />
        <Bars title="Accepted risks" metrics={group("risk_exceptions")} />
        <Bars title="State of integrations" metrics={group("integrations")} />
        {trend.length > 0 && (
          <Panel title="New vulnerability matches by week">
            <TrendChart
              name="New matches"
              data={trend.map((metric) => ({ label: metric.key.slice(5), value: metric.value }))}
            />
            <details className="mt-2 text-sm">
              <summary className="cursor-pointer text-muted-foreground">Numbers</summary>
              <ul className="mt-1">
                {trend.map((metric) => (
                  <li key={metric.key}>
                    <Link href={metricHref(metric)} className="flex justify-between py-0.5 hover:underline">
                      <span>Week from {metric.key}</span>
                      <span className="tabular-nums">{metric.value}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            </details>
          </Panel>
        )}
      </div>

      {data && data.recent_events.length > 0 && (
        <Panel title="Latest security events" className="mt-4">
          <ul className="divide-y text-sm">
            {data.recent_events.map((event) => (
              <li key={event.id} className="flex flex-wrap items-center gap-3 py-2">
                <LevelBadge value={event.severity} />
                {event.asset_id ? (
                  <Link href={`/assets/${event.asset_id}`} className="text-primary hover:underline">
                    {event.title ?? "Untitled event"}
                  </Link>
                ) : (
                  <span>{event.title ?? "Untitled event"}</span>
                )}
                <span className="ml-auto text-muted-foreground">
                  {siteName(event.site_id)}, {formatDate(event.observed_at)}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

function Panel({ title, className, children }: { title: string; className?: string; children: ReactNode }) {
  return (
    <Card aria-label={title} className={className}>
      <h2 className="mb-3 font-medium">{title}</h2>
      {children}
    </Card>
  );
}

function Tile({ name, metric }: { name: string; metric?: Metric }) {
  if (!metric) return null;
  return (
    <Link href={metricHref(metric)} className="rounded-lg border bg-card p-4 hover:bg-muted">
      <span className="block text-sm text-muted-foreground">{name}</span>
      <span className="text-2xl font-semibold">{metric.value}</span>
    </Link>
  );
}

type BarsProps = {
  title: string;
  metrics: Metric[];
  name?: (key: string) => string;
  /** The value whose share of all records is shown as a percentage. */
  good?: string;
};

function Bars({ title, metrics, name = text, good }: BarsProps) {
  if (metrics.length === 0) return null;
  const highest = Math.max(1, ...metrics.map((metric) => metric.value));
  const total = metrics.reduce((sum, metric) => sum + metric.value, 0);
  const share = metrics.find((metric) => metric.key === good)?.value;
  return (
    <Panel title={title}>
      {share !== undefined && (
        <p className="mb-2 text-sm text-muted-foreground">
          {total === 0 ? "No data yet" : `${text(good ?? "")}: ${Math.floor((share / total) * 100)}% of ${total}`}
        </p>
      )}
      <ul className="space-y-1 text-sm">
        {metrics.map((metric) => (
          <li key={metric.key}>
            <Link
              href={metricHref(metric)}
              className="grid grid-cols-[9rem_1fr_3rem] items-center gap-2 rounded px-1 py-1 hover:bg-muted"
            >
              <span className="truncate" title={name(metric.key)}>
                {name(metric.key)}
              </span>
              <span aria-hidden>
                <span
                  className="block h-2 rounded-r bg-primary"
                  style={{ width: `${(metric.value / highest) * 100}%` }}
                />
              </span>
              <span className="text-right tabular-nums">{metric.value}</span>
            </Link>
          </li>
        ))}
      </ul>
    </Panel>
  );
}
