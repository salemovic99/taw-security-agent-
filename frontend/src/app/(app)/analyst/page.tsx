"use client";

import { useState, type FormEvent } from "react";

import { AnalysisPanel, Sources, Statements, SuspiciousWarning, Unknowns } from "@/components/ai-analysis";
import { useSession } from "@/components/session";
import { Button, Card, Empty, ErrorMessage, Input, Loading, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, usePolling, type Conversation, type Message, type Page } from "@/lib/api";
import { label } from "@/lib/labels";
import { cn, formatDate } from "@/lib/utils";

const muted = "text-muted-foreground";

export default function AnalystPage() {
  const { sitesWith } = useSession();
  const sites = sitesWith("ai:use");
  const [siteId, setSiteId] = useState(sites[0]?.id ?? "");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const conversations = useApi<Page<Conversation>>("/ai/conversations?limit=50");
  const action = useAction(conversations.reload);
  const items = (conversations.data?.items ?? []).filter((item) => item.site_id === siteId);
  const selected = items.find((item) => item.id === selectedId);

  if (!siteId) return <Empty>You have no site for which you may use the AI.</Empty>;

  return (
    <>
      <PageHeader
        title="AI security analyst"
        description="Answers questions about one site from stored records and approved documents. It runs on your own server."
      />
      <label className="mb-4 block max-w-xs space-y-1 text-sm">
        <span>Site</span>
        <Select value={siteId} onChange={(event) => setSiteId(event.target.value)}>
          {sites.map((site) => (
            <option key={site.id} value={site.id}>
              {site.name}
            </option>
          ))}
        </Select>
      </label>
      <div className="mb-4 grid items-start gap-4 text-sm lg:grid-cols-[16rem_1fr]">
        <Card aria-label="Conversations" className="space-y-2">
          <Button
            className="w-full"
            disabled={action.busy}
            onClick={() =>
              action.run(async () => {
                const created = await api<Conversation>("/ai/conversations", "POST", { site_id: siteId });
                setSelectedId(created.id);
              })
            }
          >
            New conversation
          </Button>
          {action.error && <ErrorMessage error={action.error} />}
          {conversations.error && <ErrorMessage error={conversations.error} onRetry={conversations.reload} />}
          {!conversations.data && !conversations.error && <Loading />}
          <ul className="space-y-1">
            {items.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  aria-current={item.id === selectedId ? "true" : undefined}
                  className={cn(
                    "w-full rounded-md px-2 py-1.5 text-left hover:bg-muted",
                    item.id === selectedId && "bg-muted font-medium",
                  )}
                  onClick={() => setSelectedId(item.id)}
                >
                  <span className="block truncate" dir="auto">
                    {item.title ?? "New conversation"}
                  </span>
                  <span className={cn("text-xs", muted)}>{formatDate(item.updated_at)}</span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        {selected ? (
          <Chat
            key={selected.id}
            conversation={selected}
            onChanged={conversations.reload}
            onArchived={() => setSelectedId(null)}
          />
        ) : (
          <Card aria-label="Conversation">
            <Empty>Choose a conversation or start a new one. Only you can read your conversations.</Empty>
          </Card>
        )}
      </div>
      <AnalysisPanel
        key={siteId}
        title="Analyses of the whole site"
        siteId={siteId}
        agents={["network_policy", "vulnerability_analysis", "reporting"]}
      />
    </>
  );
}

type ChatProps = { conversation: Conversation; onChanged: () => void; onArchived: () => void };

function Chat({ conversation, onChanged, onArchived }: ChatProps) {
  const messages = useApi<Message[]>(`/ai/messages?conversation_id=${conversation.id}`);
  const action = useAction(() => {
    messages.reload();
    onChanged();
  });
  const waiting = messages.data?.some((item) => item.run_status === "queued" || item.run_status === "running") ?? false;
  usePolling(waiting, messages.reload);

  function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const content = String(new FormData(form).get("question"));
    void action
      .run(() => api("/ai/messages", "POST", { conversation_id: conversation.id, content }))
      .then((sent) => sent && form.reset());
  }

  return (
    <Card aria-label="Conversation" className="space-y-4">
      {messages.error && <ErrorMessage error={messages.error} onRetry={messages.reload} />}
      {!messages.data && !messages.error && <Loading />}
      {messages.data?.length === 0 && (
        <p className={muted}>
          Ask about findings, assets or your documents. Name an asset or a finding code to get details, for example
          &quot;Which findings are the most urgent?&quot;
        </p>
      )}
      <ol className="space-y-4" aria-live="polite">
        {messages.data?.map((item) => (
          <li key={item.id}>{item.message_role === "user" ? <Question item={item} /> : <Answer item={item} />}</li>
        ))}
      </ol>
      {action.error && <ErrorMessage error={action.error} />}
      <form onSubmit={send} className="flex gap-2 border-t pt-3">
        <Input
          name="question"
          aria-label="Your question"
          dir="auto"
          required
          minLength={3}
          maxLength={1500}
          autoComplete="off"
        />
        <Button type="submit" disabled={action.busy || waiting}>
          Ask
        </Button>
      </form>
      <Button
        size="sm"
        variant="ghost"
        disabled={action.busy}
        onClick={() =>
          action
            .run(() => api(`/ai/conversations/${conversation.id}`, "PATCH", { status: "archived" }))
            .then((done) => done && onArchived())
        }
      >
        Archive conversation
      </Button>
    </Card>
  );
}

function Question({ item }: { item: Message }) {
  return (
    <div className="space-y-2">
      <p className="whitespace-pre-line rounded-md bg-muted p-3" dir="auto">
        {item.content}
      </p>
      {(item.run_status === "queued" || item.run_status === "running") && (
        <Loading label={item.run_status === "queued" ? "Waiting for the AI worker" : "Preparing the answer"} />
      )}
      {item.run_status === "failed" && <ErrorMessage error={new Error(item.run_error ?? "The answer failed.")} />}
    </div>
  );
}

function Answer({ item }: { item: Message }) {
  return (
    <div className="space-y-3 rounded-md border p-3">
      <SuspiciousWarning labels={item.suspicious_sources} />
      {item.statements.length > 0 ? (
        <Statements items={item.statements} sources={item.sources} />
      ) : (
        <p dir="auto">{item.content}</p>
      )}
      {item.recommendations.length > 0 && (
        <section>
          <h3 className="mb-1 font-medium">Recommendations (assessment of the AI)</h3>
          <ul className="list-disc space-y-1 pl-5" dir="auto">
            {item.recommendations.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </section>
      )}
      <Unknowns items={item.unknowns} />
      <Sources items={item.sources} />
      <p className={muted}>
        Confidence: {label(item.confidence)}. {formatDate(item.created_at)}
      </p>
    </div>
  );
}
