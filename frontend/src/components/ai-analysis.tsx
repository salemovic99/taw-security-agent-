"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";

import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Badge, Button, Card, ErrorMessage, Loading } from "@/components/ui";
import { useAction } from "@/components/use-action";
import {
  api,
  useApi,
  usePolling,
  type AiRun,
  type Analysis,
  type AnalysisDetail,
  type Page,
  type SourceReference,
  type Statement,
} from "@/lib/api";
import { label } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const muted = "text-muted-foreground";
const AGENTS: Record<string, string> = {
  security_analysis: "Analyze finding",
  risk_analysis: "Explain risk",
  remediation_advisor: "Suggest remediation",
  network_policy: "Review network policies",
  vulnerability_analysis: "Review vulnerabilities",
  reporting: "Write a report",
};

type Props = { title: string; siteId: string; findingId?: string; agents: string[]; className?: string };

/** Starts analyses of a finding or a site and shows their results. */
export function AnalysisPanel({ title, siteId, findingId, agents, className }: Props) {
  const subject = findingId ? `finding_id=${findingId}` : `site_id=${siteId}`;
  const runs = useApi<Page<AiRun>>(`/ai/runs?${subject}&limit=20`);
  const analyses = useApi<Page<Analysis>>(`/ai/analyses?${subject}&order=desc&limit=20`);
  const [openId, setOpenId] = useState<string | null>(null);
  const [requested, setRequested] = useState<string | null>(null);
  const action = useAction(runs.reload);

  const own = (runs.data?.items ?? []).filter((run) => agents.includes(run.agent_type));
  const waiting = own.filter((run) => run.status === "queued" || run.status === "running");
  // The result of the request made here, which can also be an error.
  const last = own.find((run) => run.id === requested);
  usePolling(waiting.length > 0, runs.reload);
  // A finished run has a result that the other list does not contain yet.
  const missing = last?.analysis_id && !analyses.data?.items.some((item) => item.id === last.analysis_id);
  usePolling(Boolean(missing), analyses.reload);
  const items = (analyses.data?.items ?? []).filter((item) => agents.includes(item.agent_type));

  function start(agent: string) {
    void action.run(async () => {
      const body = findingId ? { agent_type: agent, finding_id: findingId } : { agent_type: agent, site_id: siteId };
      setRequested((await api<AiRun>("/ai/analyses", "POST", body)).id);
    });
  }

  return (
    <Card aria-label={title} className={className}>
      <div className="space-y-3 text-sm">
        <h2 className="font-medium">{title}</h2>
        <p className={muted}>
          A local language model reads the stored records. It changes nothing. Check every result before you use it.
        </p>
        <div className="flex flex-wrap gap-2">
          {agents.map((agent) => (
            <Button
              key={agent}
              size="sm"
              variant="outline"
              disabled={action.busy || waiting.some((run) => run.agent_type === agent)}
              onClick={() => start(agent)}
            >
              {AGENTS[agent]}
            </Button>
          ))}
        </div>
        {action.error && <ErrorMessage error={action.error} />}
        {runs.error && <ErrorMessage error={runs.error} onRetry={runs.reload} />}
        {analyses.error && <ErrorMessage error={analyses.error} onRetry={analyses.reload} />}
        {waiting.map((run) => (
          <p key={run.id} role="status" className={muted}>
            {AGENTS[run.agent_type]}: {run.status === "queued" ? "waiting for the AI worker" : "in progress"}. This can
            take several minutes.
          </p>
        ))}
        {last?.status === "failed" && <ErrorMessage error={new Error(last.error_message ?? "The analysis failed.")} />}
        {analyses.data && items.length === 0 && waiting.length === 0 && <p className={muted}>No analyses yet.</p>}
        <ul className="divide-y">
          {items.map((item) => (
            <li key={item.id} className="py-2">
              <button
                type="button"
                className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 text-left"
                aria-expanded={openId === item.id}
                onClick={() => setOpenId(openId === item.id ? null : item.id)}
              >
                <span className="font-medium">{AGENTS[item.agent_type]}</span>
                <ReviewBadge value={item.review_status} />
                <span className={muted}>
                  {formatDate(item.created_at)}, {item.requested_by_name ?? "Unknown"}
                </span>
                <span className="w-full">{item.summary}</span>
              </button>
              {openId === item.id && <AnalysisView id={item.id} onChanged={analyses.reload} />}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function ReviewBadge({ value }: { value: string | null }) {
  const tone = value === "accepted" ? "good" : value === "rejected" ? "off" : "neutral";
  return <Badge tone={tone}>{value === "pending" ? "Not reviewed" : label(value)}</Badge>;
}

function AnalysisView({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { canInSite } = useSession();
  const { data, error, reload } = useApi<AnalysisDetail>(`/ai/analyses/${id}`);
  const action = useAction(() => {
    reload();
    onChanged();
  });
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  const decide = (decision: string) => action.run(() => api(`/ai/analyses/${id}/review`, "POST", { decision }));

  return (
    <div className="mt-3 space-y-4 rounded-md border p-3">
      <SuspiciousWarning labels={data.suspicious_sources} />
      <Section title="Summary">
        <p>
          {data.summary} <Citations labels={data.summary_sources} sources={data.sources} />
        </p>
      </Section>
      <Section title="Facts from the records">
        <Statements items={data.observed_facts ?? []} sources={data.sources} />
      </Section>
      {data.inconsistencies.length > 0 && (
        <Section title="Contradictions">
          <Statements items={data.inconsistencies} sources={data.sources} />
        </Section>
      )}
      <Section title="Possible business impact (assessment of the AI)">
        <p>{data.business_impact}</p>
      </Section>
      <Section title="Recommendations (assessment of the AI)">
        <ol className="list-decimal space-y-2 pl-5">
          {data.recommendations?.map((item, index) => (
            <li key={index}>
              <span className="font-medium">{item.action}</span> <LevelBadge value={item.priority} />
              <p>{item.reason}</p>
              <p className={muted}>Approval: {item.approval}</p>
              <p className={muted}>Verification: {item.verification}</p>
            </li>
          ))}
        </ol>
      </Section>
      <Unknowns items={data.unknowns ?? []} />
      <Sources items={data.sources} />
      <p className={muted}>
        Confidence: {label(data.confidence)}. Model: {data.model_name ?? "Unknown"}.
        {data.reviewed_by_name && ` Reviewed by ${data.reviewed_by_name}.`}
      </p>
      {action.error && <ErrorMessage error={action.error} />}
      {data.review_status === "pending" && canInSite("ai:review", data.site_id) && (
        <div className="flex gap-2">
          <Button size="sm" disabled={action.busy} onClick={() => decide("accepted")}>
            Accept
          </Button>
          <Button size="sm" variant="outline" disabled={action.busy} onClick={() => decide("rejected")}>
            Reject
          </Button>
        </div>
      )}
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-1 font-medium">{title}</h3>
      {children}
    </section>
  );
}

export function SuspiciousWarning({ labels }: { labels: string[] }) {
  if (labels.length === 0) return null;
  return (
    <p role="note" className="rounded-md border border-destructive/40 p-2">
      {labels.join(", ")} contains text that seems to give instructions to the AI. Check the record and this result with
      care.
    </p>
  );
}

function Citations({ labels, sources }: { labels: string[]; sources: SourceReference[] }) {
  return (
    <span className={muted}>
      [
      {labels.map((value, index) => (
        <span key={value} title={sources.find((source) => source.label === value)?.title}>
          {index > 0 && ", "}
          {value}
        </span>
      ))}
      ]
    </span>
  );
}

export function Statements({ items, sources }: { items: Statement[]; sources: SourceReference[] }) {
  return (
    <ul className="list-disc space-y-1 pl-5" dir="auto">
      {items.map((item, index) => (
        <li key={index}>
          {item.text} <Citations labels={item.sources} sources={sources} />
        </li>
      ))}
    </ul>
  );
}

export function Unknowns({ items }: { items: string[] }) {
  if (items.length === 0) return null;
  return (
    <Section title="Missing or unclear">
      <ul className="list-disc space-y-1 pl-5" dir="auto">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </Section>
  );
}

const PAGES: Record<string, string> = { finding: "/findings", asset: "/assets" };

export function Sources({ items }: { items: SourceReference[] }) {
  if (items.length === 0) return null;
  return (
    <details>
      <summary className="cursor-pointer font-medium">Sources ({items.length})</summary>
      <ul className="mt-1 space-y-1">
        {items.map((item) => (
          <li key={item.label} className="flex flex-wrap gap-x-3">
            <span>{item.label}</span>
            {PAGES[item.kind] && item.record_id ? (
              <Link href={`${PAGES[item.kind]}/${item.record_id}`} className="text-primary hover:underline">
                {item.title}
              </Link>
            ) : (
              <span>{item.title}</span>
            )}
            <span className={muted}>
              {label(item.kind)}
              {item.observed_at && `, ${formatDate(item.observed_at)}`}
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}
