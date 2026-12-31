"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type FormEvent, type ReactNode } from "react";

import { RiskPanel } from "@/app/(app)/findings/[id]/risk-panel";
import { TaskPanel } from "@/app/(app)/findings/[id]/task-panel";
import { AnalysisPanel } from "@/components/ai-analysis";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Badge, Button, Card, ErrorMessage, Input, Loading, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type FindingDetail, type Page } from "@/lib/api";
import { label } from "@/lib/labels";
import { endOfDay, formatDate } from "@/lib/utils";

const NEEDS_REASON = ["false_positive", "resolved", "reopened"];
const muted = "text-muted-foreground";

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const { me, canInSite, siteName } = useSession();
  const { data: finding, error, reload } = useApi<FindingDetail>(`/findings/${id}`);
  const action = useAction(reload);

  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!finding) return <Loading />;
  const may = (permission: string) => canInSite(permission, finding.site_id);
  const update = (body: object) => action.run(() => api(`/findings/${finding.id}`, "PATCH", body));

  function comment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const text = String(new FormData(form).get("comment"));
    void action
      .run(() => api(`/findings/${finding!.id}/comments`, "POST", { comment: text }))
      .then((saved) => saved && form.reset());
  }

  return (
    <>
      <PageHeader title={finding.title} description={`${finding.finding_code}, ${siteName(finding.site_id)}`} />
      {action.error && <ErrorMessage error={action.error} />}
      <div className="mt-2 grid items-start gap-4 text-sm lg:grid-cols-2">
        <Card className="space-y-4" aria-label="Summary">
          <p>{finding.description}</p>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            <Fact name="Status">
              <Badge>{label(finding.status)}</Badge>
            </Fact>
            <Fact name="Severity">
              <LevelBadge value={finding.severity} />
            </Fact>
            <Fact name="Confidence">{label(finding.confidence)}</Fact>
            <Fact name="Asset">
              {finding.asset_id ? (
                <Link href={`/assets/${finding.asset_id}`} className="text-primary hover:underline">
                  {finding.asset_name}
                </Link>
              ) : (
                "None"
              )}
            </Fact>
            <Fact name="First detected">{formatDate(finding.first_seen_at)}</Fact>
            <Fact name="Last detected">{formatDate(finding.last_seen_at)}</Fact>
            <Fact name="Times detected">{finding.occurrence_count}</Fact>
            <Fact name="Owner">{finding.owner_name ?? "Nobody"}</Fact>
            <Fact name="Due">{finding.due_at ? formatDate(finding.due_at) : "Not set"}</Fact>
          </dl>
          {may("findings:triage") && (
            <div className="flex flex-wrap items-end gap-2 border-t pt-3">
              <Button
                size="sm"
                variant="outline"
                disabled={action.busy}
                onClick={() => update({ owner_id: finding.owner_id === me.user.id ? null : me.user.id })}
              >
                {finding.owner_id === me.user.id ? "Give up ownership" : "Take ownership"}
              </Button>
              <label className="space-y-1">
                <span className={muted}>Due date</span>
                <Input
                  type="date"
                  className="w-auto"
                  disabled={action.busy}
                  onChange={(event) => event.target.value && update({ due_at: endOfDay(event.target.value) })}
                />
              </label>
            </div>
          )}
        </Card>

        <StatusForm key={finding.status} finding={finding} onChanged={reload} />
        {may("risk:read") && <RiskPanel finding={finding} onChanged={reload} />}
        {may("remediation:read") && <TaskPanel finding={finding} onChanged={reload} />}

        {may("ai:use") && (
          <AnalysisPanel
            title="AI analysis"
            siteId={finding.site_id}
            findingId={finding.id}
            agents={["security_analysis", "risk_analysis", "remediation_advisor"]}
            className="lg:col-span-2"
          />
        )}

        <Card aria-label="Evidence">
          <h2 className="mb-2 font-medium">Evidence</h2>
          <ul className="divide-y">
            {finding.evidence.map((item) => (
              <li key={item.evidence_id} className="flex flex-wrap gap-x-4 py-1.5">
                <span className="mr-auto">{label(item.evidence_type)}</span>
                <span className={muted}>{label(item.relationship_type)}</span>
                <span className={muted}>{formatDate(item.observed_at)}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card aria-label="Comments" className="space-y-3">
          <h2 className="font-medium">Comments</h2>
          {finding.comments.length === 0 && <p className={muted}>No comments.</p>}
          <ul className="space-y-2">
            {finding.comments.map((item) => (
              <li key={item.id}>
                <span className={muted}>
                  {item.author_name ?? "Unknown"}, {formatDate(item.created_at)}
                </span>
                <p className="whitespace-pre-line">{item.comment}</p>
              </li>
            ))}
          </ul>
          {may("findings:comment") && (
            <form onSubmit={comment} className="flex gap-2">
              <Input name="comment" aria-label="New comment" required maxLength={5000} />
              <Button type="submit" variant="outline" disabled={action.busy}>
                Add
              </Button>
            </form>
          )}
        </Card>

        <Card aria-label="History" className="lg:col-span-2">
          <h2 className="mb-2 font-medium">History</h2>
          <ol className="divide-y">
            {finding.history.map((item) => (
              <li key={item.id} className="flex flex-wrap gap-x-4 py-1.5">
                <span className={muted}>{formatDate(item.changed_at)}</span>
                <span>
                  {item.previous_status && `${label(item.previous_status)} → `}
                  {label(item.new_status)}
                </span>
                <span className={muted}>{item.actor_name ?? "Automatic"}</span>
                {item.reason && <span>{item.reason}</span>}
              </li>
            ))}
          </ol>
        </Card>
      </div>
    </>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <dt className={muted}>{name}</dt>
      <dd className="mt-0.5">{children}</dd>
    </div>
  );
}

type AssetEvidence = { id: string; evidence_type: string | null; observed_at: string | null };

function StatusForm({ finding, onChanged }: { finding: FindingDetail; onChanged: () => void }) {
  const [status, setStatus] = useState("");
  const action = useAction(onChanged);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void action.run(() =>
      api(`/findings/${finding.id}/status`, "POST", {
        status,
        reason: String(form.get("reason") ?? "").trim() || null,
        evidence_id: form.get("evidence") || null,
      }),
    );
  }

  return (
    <Card aria-label="Change status">
      <h2 className="mb-2 font-medium">Change status</h2>
      {finding.allowed_changes.length === 0 ? (
        <p className={muted}>
          {finding.status === "risk_accepted"
            ? "The risk is accepted until its exception expires or is revoked."
            : "You cannot change the status now."}
        </p>
      ) : (
        <form onSubmit={submit} className="space-y-3">
          {action.error && <ErrorMessage error={action.error} />}
          <label className="block space-y-1">
            <span>New status</span>
            <Select required value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="">Choose</option>
              {finding.allowed_changes.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </Select>
          </label>
          {status === "resolved" && <EvidenceChoice finding={finding} />}
          <label className="block space-y-1">
            <span>Reason{!NEEDS_REASON.includes(status) && " (optional)"}</span>
            <Input name="reason" required={NEEDS_REASON.includes(status)} minLength={5} maxLength={2000} />
          </label>
          <Button type="submit" disabled={action.busy || !status}>
            Save status
          </Button>
        </form>
      )}
    </Card>
  );
}

function EvidenceChoice({ finding }: { finding: FindingDetail }) {
  const { data, error } = useApi<Page<AssetEvidence>>(`/evidence?asset_id=${finding.asset_id}&limit=100`);
  if (error) return <ErrorMessage error={error} />;
  if (!data) return <Loading />;
  const used = new Set(finding.evidence.map((item) => item.evidence_id));
  const newer = data.items.filter(
    (item) =>
      !used.has(item.id) &&
      item.observed_at &&
      (!finding.last_seen_at || Date.parse(item.observed_at) > Date.parse(finding.last_seen_at)),
  );
  return (
    <label className="block space-y-1">
      <span>Evidence that the problem is solved</span>
      <Select name="evidence" required>
        <option value="">{newer.length ? "Choose" : "No newer evidence exists for this asset"}</option>
        {newer.map((item) => (
          <option key={item.id} value={item.id}>
            {label(item.evidence_type)}, {formatDate(item.observed_at)}
          </option>
        ))}
      </Select>
    </label>
  );
}
