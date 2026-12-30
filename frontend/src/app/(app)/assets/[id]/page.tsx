"use client";

import { useParams } from "next/navigation";
import { useState, type ReactNode } from "react";

import { MANAGED_FIELDS, TECHNICAL_FIELDS } from "@/app/(app)/assets/fields";
import { RecordForm } from "@/components/record-form";
import { useSession } from "@/components/session";
import { FreshnessBadge } from "@/components/status";
import { Badge, Button, Card, ErrorMessage, Loading, PageHeader } from "@/components/ui";
import { useApi, type AssetDetail, type Freshness, type Page } from "@/lib/api";
import { label } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

type Interface = {
  id: string;
  interface_name: string | null;
  link_status: string | null;
  speed_mbps: number | null;
  ip_address: string | null;
};
type Software = { id: string; product_name: string; vendor: string | null; version: string | null };
type Compliance = {
  id: string;
  compliance_status: string;
  protection_status: string | null;
  encryption_status: string | null;
  observed_at: string | null;
  freshness: Freshness;
};
type SecurityEvent = { id: string; title: string | null; severity: string | null; observed_at: string | null };
type Snapshot = {
  id: string;
  snapshot_version: number | null;
  configuration_type: string | null;
  sanitized_configuration: { lines?: string[] } | null;
  captured_at: string | null;
};
type Evidence = { id: string; evidence_type: string | null; collected_at: string; content_hash: string };

type SectionProps<T> = { title: string; path: string; assetId: string; empty: string; render: (item: T) => ReactNode };

function Section<T extends { id: string }>({ title, path, assetId, empty, render }: SectionProps<T>) {
  const { data, error, reload } = useApi<Page<T>>(`${path}?asset_id=${assetId}&limit=50`);
  return (
    <Card aria-label={title} className="text-sm">
      <h2 className="mb-2 font-medium">
        {title}
        {data && data.total > 0 && <span className="text-muted-foreground"> ({data.total})</span>}
      </h2>
      {error && <ErrorMessage error={error} onRetry={reload} />}
      {!data && !error && <Loading />}
      {data?.items.length === 0 && <p className="text-muted-foreground">{empty}</p>}
      <ul className="divide-y">
        {data?.items.map((item) => (
          <li key={item.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-1.5">
            {render(item)}
          </li>
        ))}
      </ul>
      {data && data.total > data.items.length && (
        <p className="pt-2 text-muted-foreground">Showing the latest {data.items.length}.</p>
      )}
    </Card>
  );
}

const muted = "text-muted-foreground";

export default function AssetPage() {
  const { id } = useParams<{ id: string }>();
  const { canInSite, siteName } = useSession();
  const { data: asset, error, reload } = useApi<AssetDetail>(`/assets/${id}`);
  const [editing, setEditing] = useState(false);

  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!asset) return <Loading />;
  const may = (permission: string) => canInSite(permission, asset.site_id);
  const facts: [string, ReactNode][] = [
    ["Data", <FreshnessBadge key="data" value={asset.freshness} since={asset.last_seen_at} />],
    ["Last seen (Riyadh)", formatDate(asset.last_seen_at)],
    ["Availability", label(asset.availability_status)],
    ["Zone", asset.zone_name ?? "Unknown"],
    ["IP address", asset.primary_ip ?? "Unknown"],
    ["MAC address", asset.primary_mac ?? "Unknown"],
    ["Hostname", asset.hostname ?? "Unknown"],
    ["Vendor and model", [asset.vendor, asset.model].filter(Boolean).join(" ") || "Unknown"],
    ["Serial number", asset.serial_number ?? "Unknown"],
    ["Operating system", [asset.operating_system, asset.os_version].filter(Boolean).join(" ") || "Unknown"],
    ["Firmware", asset.firmware_version ?? "Unknown"],
    ["Management", label(asset.management_status)],
    ["Criticality", asset.criticality ?? "Not rated"],
    ["Lifecycle", asset.lifecycle_status ? label(asset.lifecycle_status) : "Not set"],
    ["Location", asset.physical_location ?? "Not set"],
    ["Identity confidence", label(asset.identity_confidence)],
  ];

  return (
    <>
      <PageHeader title={asset.display_name} description={`${label(asset.asset_type)}, ${siteName(asset.site_id)}`} />
      {may("assets:manage") && !editing && (
        <Button variant="outline" className="mb-4" onClick={() => setEditing(true)}>
          Edit
        </Button>
      )}
      {editing && (
        <RecordForm
          title={`Edit ${asset.display_name}`}
          // The API refuses changes to details that a source maintains.
          fields={asset.sources.length > 0 ? MANAGED_FIELDS : [...MANAGED_FIELDS, ...TECHNICAL_FIELDS]}
          record={asset}
          path={`/assets/${asset.id}`}
          onSaved={reload}
          onClose={() => setEditing(false)}
        />
      )}
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card className="lg:col-span-2">
          <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
            {facts.map(([name, value]) => (
              <div key={name}>
                <dt className={muted}>{name}</dt>
                <dd className="mt-0.5 break-words">{value}</dd>
              </div>
            ))}
          </dl>
        </Card>

        <Card aria-label="Sources" className="text-sm">
          <h2 className="mb-2 font-medium">Sources</h2>
          {asset.sources.length === 0 && <p className={muted}>Added by hand. No integration has confirmed this device.</p>}
          <ul className="divide-y">
            {asset.sources.map((source) => (
              <li key={`${source.integration_name}:${source.external_id}`} className="py-1.5">
                {source.integration_name}
                <span className={`block ${muted}`}>
                  Match confidence: {label(source.match_confidence).toLowerCase()}. Seen {formatDate(source.observed_at)}.
                </span>
              </li>
            ))}
          </ul>
        </Card>

        {may("compliance:read") && (
          <Section<Compliance>
            title="Compliance"
            path="/endpoint-compliance"
            assetId={asset.id}
            empty="No compliance information."
            render={(item) => (
              <>
                <Badge
                  tone={
                    item.compliance_status === "compliant"
                      ? "good"
                      : item.compliance_status === "noncompliant"
                        ? "off"
                        : "neutral"
                  }
                >
                  {label(item.compliance_status)}
                </Badge>
                <span>Protection: {label(item.protection_status).toLowerCase()}</span>
                <span>Encryption: {label(item.encryption_status).toLowerCase()}</span>
                <FreshnessBadge value={item.freshness} since={item.observed_at} />
              </>
            )}
          />
        )}
        <Section<Interface>
          title="Interfaces"
          path="/asset-interfaces"
          assetId={asset.id}
          empty="No interfaces reported."
          render={(item) => (
            <>
              <span className="mr-auto">{item.interface_name}</span>
              <span className={muted}>
                {label(item.link_status)}
                {item.link_status === "up" && item.speed_mbps !== null && `, ${item.speed_mbps} Mbps`}
              </span>
            </>
          )}
        />
        <Section<Software>
          title="Software"
          path="/software-inventory"
          assetId={asset.id}
          empty="No software reported."
          render={(item) => (
            <>
              <span className="mr-auto">{item.product_name}</span>
              <span className={muted}>{item.version ?? "Version unknown"}</span>
            </>
          )}
        />
        {may("security_events:read") && (
          <Section<SecurityEvent>
            title="Security events"
            path="/security-events"
            assetId={asset.id}
            empty="No events reported."
            render={(item) => (
              <>
                <Badge>{label(item.severity)}</Badge>
                <span className="mr-auto">{item.title}</span>
                <span className={muted}>{formatDate(item.observed_at)}</span>
              </>
            )}
          />
        )}
        {may("evidence:read") && (
          <>
            <Section<Snapshot>
              title="Configurations"
              path="/configuration-snapshots"
              assetId={asset.id}
              empty="No configuration imported."
              render={(item) => (
                <details className="w-full">
                  <summary>
                    Version {item.snapshot_version}, {item.configuration_type}, {formatDate(item.captured_at)}
                  </summary>
                  <pre className="mt-2 max-h-80 overflow-auto rounded bg-muted p-3 text-xs">
                    {item.sanitized_configuration?.lines?.join("\n") ?? "Empty"}
                  </pre>
                </details>
              )}
            />
            <Section<Evidence>
              title="Evidence"
              path="/evidence"
              assetId={asset.id}
              empty="No evidence stored."
              render={(item) => (
                <>
                  <span className="mr-auto">{label(item.evidence_type)}</span>
                  <span className={`font-mono text-xs ${muted}`} title={item.content_hash}>
                    {item.content_hash.slice(0, 12)}
                  </span>
                  <span className={muted}>{formatDate(item.collected_at)}</span>
                </>
              )}
            />
          </>
        )}
      </div>
    </>
  );
}
