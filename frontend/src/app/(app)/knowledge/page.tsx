"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useRef, useState, type FormEvent } from "react";

import { DataTable, ListControls, useList } from "@/components/data-table";
import { useSession } from "@/components/session";
import { Badge, Button, Card, ErrorMessage, Input, Loading, PageHeader, Select } from "@/components/ui";
import { useAction } from "@/components/use-action";
import { api, useApi, type KnowledgeDocument } from "@/lib/api";
import { label, options } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

const TYPES = ["policy", "procedure", "guideline", "reference"];
const muted = "text-muted-foreground";

export default function KnowledgePage() {
  const { canSomewhere, siteName } = useSession();
  const list = useList<KnowledgeDocument>("/knowledge-documents", "title", { fromUrl: true });
  const [adding, setAdding] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const columns: ColumnDef<KnowledgeDocument>[] = [
    { id: "title", header: "Title", enableSorting: true, cell: ({ row }) => row.original.title },
    { id: "type", header: "Type", cell: ({ row }) => label(row.original.document_type) },
    { id: "version", header: "Version", cell: ({ row }) => row.original.version ?? "None" },
    {
      id: "scope",
      header: "Applies to",
      cell: ({ row }) => (row.original.site_id ? siteName(row.original.site_id) : "All sites"),
    },
    { id: "classification", header: "Classification", cell: ({ row }) => label(row.original.classification) },
    {
      id: "status",
      header: "Status",
      cell: ({ row }) => (
        <Badge tone={row.original.status === "approved" ? "good" : "neutral"}>{label(row.original.status)}</Badge>
      ),
    },
    {
      id: "searchable",
      header: "Used by the AI",
      cell: ({ row }) =>
        row.original.is_searchable ? "Yes" : row.original.status === "approved" ? "Not prepared yet" : "No",
    },
    {
      id: "updated_at",
      header: "Changed",
      enableSorting: true,
      cell: ({ row }) => formatDate(row.original.updated_at),
    },
    {
      id: "open",
      header: "",
      cell: ({ row }) => (
        <Button
          size="sm"
          variant="outline"
          aria-label={`Open ${row.original.title}`}
          onClick={() => setSelectedId(row.original.id)}
        >
          Open
        </Button>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Knowledge base"
        description="Internal rules and procedures that the AI may cite. A second person must approve each document."
      />
      {canSomewhere("knowledge:manage") && !adding && (
        <Button className="mb-4" onClick={() => setAdding(true)}>
          Add document
        </Button>
      )}
      {adding && (
        <NewDocument
          onSaved={() => {
            setAdding(false);
            list.reload();
          }}
          onClose={() => setAdding(false)}
        />
      )}
      <ListControls
        list={list}
        searchLabel="Search title"
        filters={[
          { name: "status", label: "Status", options: options(["draft", "approved", "rejected", "retired"]) },
        ]}
      />
      <DataTable list={list} columns={columns} empty="No documents match these filters." />
      {selectedId && <DocumentView key={selectedId} id={selectedId} onChanged={list.reload} />}
    </>
  );
}

function NewDocument({ onSaved, onClose }: { onSaved: () => void; onClose: () => void }) {
  const { can, sitesWith } = useSession();
  const action = useAction(onSaved);
  const content = useRef<HTMLTextAreaElement>(null);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void action.run(() =>
      api("/knowledge-documents", "POST", {
        title: form.get("title"),
        version: form.get("version"),
        document_type: form.get("document_type"),
        classification: form.get("classification"),
        site_id: form.get("site_id") || null,
        source_reference: String(form.get("source_reference")).trim() || null,
        content: form.get("content"),
      }),
    );
  }

  return (
    <Card aria-label="New document" className="mb-4">
      <form onSubmit={submit} className="space-y-4 text-sm">
        <h2 className="font-medium">New document</h2>
        <p className={muted}>Do not enter passwords or keys. Known patterns are removed, but not every one is recognized.</p>
        {action.error && <ErrorMessage error={action.error} />}
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="space-y-1">
            <span>Title</span>
            <Input name="title" required maxLength={255} />
          </label>
          <label className="space-y-1">
            <span>Version</span>
            <Input name="version" required maxLength={50} defaultValue="1.0" />
          </label>
          <label className="space-y-1">
            <span>Type</span>
            <Select name="document_type" required>
              {TYPES.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </Select>
          </label>
          <label className="space-y-1">
            <span>Applies to</span>
            <Select name="site_id" required={!can("knowledge:manage")}>
              <option value="">{can("knowledge:manage") ? "All sites" : "Choose a site"}</option>
              {sitesWith("knowledge:manage").map((site) => (
                <option key={site.id} value={site.id}>
                  {site.name}
                </option>
              ))}
            </Select>
          </label>
          <label className="space-y-1">
            <span>Classification</span>
            <Select name="classification">
              <option value="internal">Internal: everyone who may read documents</option>
              <option value="confidential">Confidential: only editors and approvers</option>
            </Select>
          </label>
          <label className="space-y-1">
            <span>Where the original is (optional)</span>
            <Input name="source_reference" maxLength={500} />
          </label>
        </div>
        <label className="block space-y-1">
          <span>Load a text file (optional)</span>
          <input
            type="file"
            accept=".txt,.md,text/plain,text/markdown"
            className="block"
            onChange={async (event) => {
              const file = event.target.files?.[0];
              if (file && content.current) content.current.value = await file.text();
            }}
          />
        </label>
        <label className="block space-y-1">
          <span>Text</span>
          <textarea
            ref={content}
            name="content"
            required
            maxLength={200000}
            rows={12}
            dir="auto"
            className="w-full rounded-md border bg-background p-3 text-sm"
          />
        </label>
        <div className="flex gap-2">
          <Button type="submit" disabled={action.busy}>
            Save draft
          </Button>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  );
}

function DocumentView({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { me, can, canInSite } = useSession();
  const { data, error, reload } = useApi<KnowledgeDocument & { content: string }>(`/knowledge-documents/${id}`);
  const action = useAction(() => {
    reload();
    onChanged();
  });
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  const mayApprove = data.site_id ? canInSite("knowledge:approve", data.site_id) : can("knowledge:approve");
  const decide = (decision: string) => action.run(() => api(`/knowledge-documents/${id}/decision`, "POST", { decision }));

  return (
    <Card aria-label={data.title} className="mt-4 space-y-3 text-sm">
      <h2 className="font-medium">{data.title}</h2>
      {data.source_reference && <p className={muted}>Original: {data.source_reference}</p>}
      <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 font-sans" dir="auto">
        {data.content}
      </pre>
      {action.error && <ErrorMessage error={action.error} />}
      {mayApprove && data.status === "draft" && (
        <div className="flex flex-wrap items-center gap-2">
          {data.created_by === me.user.id ? (
            <span className={muted}>Somebody else must approve your document.</span>
          ) : (
            <Button size="sm" disabled={action.busy} onClick={() => decide("approved")}>
              Approve
            </Button>
          )}
          <Button size="sm" variant="outline" disabled={action.busy} onClick={() => decide("rejected")}>
            Reject
          </Button>
        </div>
      )}
      {mayApprove && data.status === "approved" && (
        <Button
          size="sm"
          variant="destructive"
          disabled={action.busy}
          onClick={() => {
            if (window.confirm("Retire this document? The AI no longer uses it.")) {
              void action.run(() => api(`/knowledge-documents/${id}/retire`, "POST"));
            }
          }}
        >
          Retire document
        </Button>
      )}
    </Card>
  );
}
