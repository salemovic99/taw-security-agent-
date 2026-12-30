"use client";

import { useState } from "react";

import { RecordForm } from "@/components/record-form";
import { useSession } from "@/components/session";
import { LevelBadge } from "@/components/status";
import { Button, Card, ErrorMessage, Input, Loading } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type Assessment, type Finding, type Page, type RiskException } from "@/lib/api";
import { label } from "@/lib/labels";
import { endOfDay, formatDate } from "@/lib/utils";

const FACTORS = [
  ["technical_severity", "Technical severity"],
  ["asset_criticality", "Asset criticality"],
  ["network_exposure", "Network exposure"],
  ["threat_relevance", "Threat relevance"],
  ["missing_controls", "Missing controls"],
] as const;
const CAN_BE_ACCEPTED = ["confirmed", "remediation_planned", "in_progress", "awaiting_validation"];
const muted = "text-muted-foreground";

type Props = { finding: Finding; onChanged: () => void };

export function RiskPanel({ finding, onChanged }: Props) {
  const { canInSite } = useSession();
  const assessments = useApi<Page<Assessment>>(`/risk-assessments?finding_id=${finding.id}&limit=1`);
  const [assessing, setAssessing] = useState(false);
  const latest = assessments.data?.items[0];

  return (
    <Card aria-label="Risk" className="space-y-3">
      <h2 className="font-medium">Risk</h2>
      {assessments.error && <ErrorMessage error={assessments.error} onRetry={assessments.reload} />}
      {!assessments.data && !assessments.error && <Loading />}
      {assessments.data && !latest && <p className={muted}>Not calculated yet.</p>}
      {latest && (
        <>
          <p>
            <span className="mr-2 text-lg font-semibold">
              {latest.adjusted_score ?? latest.calculated_score ?? "No score"}
            </span>
            <LevelBadge value={latest.risk_level} provisional={latest.is_provisional} />
          </p>
          {latest.adjusted_score !== null && <p className={muted}>Adjusted from {latest.calculated_score}.</p>}
          <dl className="grid grid-cols-2 gap-1">
            {FACTORS.map(([name, text]) => (
              <div key={name} className="contents">
                <dt className={muted}>{text}</dt>
                <dd>{latest[name] ?? "Unknown"}</dd>
              </div>
            ))}
            <dt className={muted}>Evidence coverage</dt>
            <dd>{latest.evidence_coverage}%</dd>
          </dl>
          <p className={muted}>
            {latest.justification} {formatDate(latest.assessed_at)}
          </p>
        </>
      )}
      {canInSite("risk:assess", finding.site_id) &&
        (assessing ? (
          <RecordForm
            title="Assess the risk"
            hidden={{ finding_id: finding.id }}
            fields={[
              ...FACTORS.slice(2).map(([name, text]) => ({
                name,
                label: text,
                type: "number" as const,
                min: 0,
                max: 100,
                hint: "Empty: calculate",
              })),
              { name: "adjusted_score", label: "Adjusted score", type: "number", min: 0, max: 100 },
              { name: "justification", label: "Justification", required: true, maxLength: 2000 },
            ]}
            path="/risk-assessments"
            onSaved={() => {
              assessments.reload();
              onChanged();
            }}
            onClose={() => setAssessing(false)}
          />
        ) : (
          <Button size="sm" variant="outline" onClick={() => setAssessing(true)}>
            Assess
          </Button>
        ))}
      {canInSite("risk_exceptions:read", finding.site_id) && <Exceptions finding={finding} onChanged={onChanged} />}
    </Card>
  );
}

function Exceptions({ finding, onChanged }: Props) {
  const { canInSite } = useSession();
  const list = useApi<Page<RiskException>>(`/risk-exceptions?finding_id=${finding.id}&limit=5`);
  const action = useAction(() => {
    list.reload();
    onChanged();
  });
  const isOpen = list.data?.items.some((item) => ["requested", "approved"].includes(item.status));
  const mayRequest =
    canInSite("risk_exceptions:request", finding.site_id) && CAN_BE_ACCEPTED.includes(finding.status) && !isOpen;

  return (
    <div className="space-y-2 border-t pt-3">
      <h3 className="font-medium">Exceptions</h3>
      {list.error && <ErrorMessage error={list.error} onRetry={list.reload} />}
      {list.data?.items.length === 0 && <p className={muted}>None.</p>}
      <ul>
        {list.data?.items.map((item) => (
          <li key={item.id}>
            {label(item.status)}, until {formatDate(item.expires_at)}: {item.justification}
          </li>
        ))}
      </ul>
      {action.error && <ErrorMessage error={action.error} />}
      {mayRequest && list.data && (
        <form
          className="grid gap-2 sm:grid-cols-2"
          onSubmit={(event) => {
            event.preventDefault();
            const form = new FormData(event.currentTarget);
            void action.run(() =>
              api("/risk-exceptions", "POST", {
                finding_id: finding.id,
                justification: form.get("justification"),
                compensating_controls: String(form.get("controls")).trim() || null,
                expires_at: endOfDay(String(form.get("until"))),
              }),
            );
          }}
        >
          <Input name="justification" aria-label="Justification of the exception" placeholder="Justification" required minLength={5} maxLength={2000} />
          <Input name="controls" aria-label="Compensating controls" placeholder="Compensating controls (optional)" maxLength={5000} />
          <Input name="until" type="date" aria-label="Exception ends on" required />
          <Button type="submit" variant="outline" disabled={action.busy}>
            Request exception
          </Button>
        </form>
      )}
    </div>
  );
}
