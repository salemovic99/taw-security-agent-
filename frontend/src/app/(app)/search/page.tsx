"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { Card, Empty, ErrorMessage, Loading, PageHeader } from "@/components/ui";
import { useApi, type SearchGroup } from "@/lib/api";

type Hit = SearchGroup["hits"][number];
const byTitle = (page: string) => (hit: Hit) => `${page}?q=${encodeURIComponent(hit.title.slice(0, 100))}`;

const KINDS: Record<SearchGroup["kind"], { title: string; page: string; href: (hit: Hit) => string }> = {
  asset: { title: "Assets", page: "/assets", href: (hit) => `/assets/${hit.id}` },
  finding: { title: "Findings", page: "/findings", href: (hit) => `/findings/${hit.id}` },
  vulnerability: { title: "Vulnerabilities", page: "/vulnerabilities", href: byTitle("/vulnerabilities") },
  remediation_task: { title: "Remediation tasks", page: "/remediation", href: byTitle("/remediation") },
  policy: { title: "Policies", page: "/policies", href: byTitle("/policies") },
  document: { title: "Documents", page: "/knowledge", href: byTitle("/knowledge") },
};

export default function SearchPage() {
  const query = (useSearchParams().get("q") ?? "").trim();
  return (
    <>
      <PageHeader title="Search results" description={query ? `Records that contain "${query}".` : "Enter a search text."} />
      {query.length >= 2 ? <Results query={query} /> : <Empty>Enter at least two characters at the top.</Empty>}
    </>
  );
}

function Results({ query }: { query: string }) {
  const text = encodeURIComponent(query.slice(0, 100));
  const { data, error, reload } = useApi<SearchGroup[]>(`/search?q=${text}`);
  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data) return <Loading />;
  if (data.length === 0) return <Empty>Nothing was found that you may see.</Empty>;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {data.map((group) => {
        const kind = KINDS[group.kind];
        return (
          <Card key={group.kind} aria-label={kind.title} className="text-sm">
            <h2 className="mb-2 font-medium">
              {kind.title} ({group.total})
            </h2>
            <ul className="space-y-1">
              {group.hits.map((hit) => (
                <li key={hit.id}>
                  <Link href={kind.href(hit)} className="text-primary hover:underline">
                    {hit.title}
                  </Link>
                  {hit.detail && <span className="ml-2 text-muted-foreground">{hit.detail}</span>}
                </li>
              ))}
            </ul>
            {group.total > group.hits.length && (
              <Link href={`${kind.page}?q=${text}`} className="mt-2 inline-block text-muted-foreground hover:underline">
                Show all {group.total}
              </Link>
            )}
          </Card>
        );
      })}
    </div>
  );
}
