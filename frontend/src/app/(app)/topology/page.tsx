"use client";

import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import { useTheme } from "next-themes";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";

import "@xyflow/react/dist/style.css";

import { useSession } from "@/components/session";
import { FreshnessBadge } from "@/components/status";
import { Badge, Button, Empty, ErrorMessage, Loading, PageHeader, Select } from "@/components/ui";
import { api, useApi, type Topology } from "@/lib/api";
import { label } from "@/lib/labels";

const ROW: Record<string, number> = { gateway: 0, firewall: 0, switch: 1, access_point: 2 };
const PER_ROW = 8;

/** Gateways on top, then switches, access points and all other devices. */
function layout(nodes: Topology["nodes"]): Node[] {
  const rows = Map.groupBy(nodes, (node) => ROW[node.asset_type] ?? 3);
  let y = 0;
  return [...rows.keys()]
    .sort((a, b) => a - b)
    .flatMap((key) => {
      const members = rows.get(key) ?? [];
      const top = y;
      y += Math.ceil(members.length / PER_ROW) * 110 + 50;
      return members.map((node, index) => {
        const inRow = Math.min(PER_ROW, members.length - Math.floor(index / PER_ROW) * PER_ROW);
        return {
          id: node.id,
          position: { x: ((index % PER_ROW) - (inRow - 1) / 2) * 200, y: top + Math.floor(index / PER_ROW) * 110 },
          data: { label: `${node.display_name}\n${label(node.asset_type)}\n${node.primary_ip ?? "No address"}` },
          className: "whitespace-pre-line",
          style: { width: 170, opacity: node.freshness === "current" ? 1 : 0.55 },
        };
      });
    });
}

/** Solid: seen by a source or verified by a person. Dashed: only a guess. */
function toEdges(edges: Topology["edges"]): Edge[] {
  return edges.map((edge) => {
    const guess = edge.verification_status === "inferred";
    return {
      id: edge.id,
      source: edge.source_asset_id,
      target: edge.destination_asset_id,
      label: guess ? "inferred" : undefined,
      style: {
        strokeWidth: guess ? 1 : 2,
        strokeDasharray: guess ? "6 4" : undefined,
        opacity: edge.freshness === "current" ? 1 : 0.5,
      },
    };
  });
}

export default function TopologyPage() {
  const { sitesWith } = useSession();
  const sites = sitesWith("topology:read");
  const [chosen, setChosen] = useState("");
  const siteId = chosen || sites.find((site) => site.code === "HQ")?.id || sites[0]?.id;

  return (
    <>
      <PageHeader
        title="Network topology"
        description="Solid lines were observed or verified. Dashed lines are only inferred and need a review."
      />
      {siteId ? (
        <>
          <Select
            aria-label="Site"
            className="mb-3 w-auto"
            value={siteId}
            onChange={(event) => setChosen(event.target.value)}
          >
            {sites.map((site) => (
              <option key={site.id} value={site.id}>
                {site.name}
              </option>
            ))}
          </Select>
          <SiteTopology key={siteId} siteId={siteId} />
        </>
      ) : (
        <Empty>No active site is available to you.</Empty>
      )}
    </>
  );
}

function SiteTopology({ siteId }: { siteId: string }) {
  const { canInSite } = useSession();
  const router = useRouter();
  const { resolvedTheme } = useTheme();
  const { data, error, reload } = useApi<Topology>(`/topology?site_id=${siteId}`);
  const [failure, setFailure] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const graph = useMemo(() => data && { nodes: layout(data.nodes), edges: toEdges(data.edges) }, [data]);

  if (error) return <ErrorMessage error={error} onRetry={reload} />;
  if (!data || !graph) return <Loading />;
  if (data.nodes.length === 0) return <Empty>No devices are known at this site yet.</Empty>;

  const names = new Map(data.nodes.map((node) => [node.id, node]));
  const mayReview = canInSite("topology:manage", siteId);

  async function review(id: string, verification_status: "verified" | "rejected") {
    setBusy(true);
    setFailure(null);
    try {
      await api(`/asset-relationships/${id}`, "PATCH", { verification_status });
      reload();
    } catch (reason) {
      setFailure(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  const device = (id: string, port: string | null) => (
    <>
      <Link href={`/assets/${id}`} className="text-primary hover:underline">
        {names.get(id)?.display_name}
      </Link>
      {port && <span className="text-muted-foreground"> {port}</span>}
    </>
  );

  return (
    <div className="space-y-4">
      {(data.total_assets > data.nodes.length || data.hidden_edges > 0) && (
        <p role="status" className="text-sm text-muted-foreground">
          Showing {data.nodes.length} of {data.total_assets} devices. {data.hidden_edges} connections lead to devices that
          are not shown.
        </p>
      )}
      <div className="h-[28rem] rounded-lg border bg-card" aria-label="Topology diagram. The table below has the same connections.">
        <ReactFlow
          nodes={graph.nodes}
          edges={graph.edges}
          colorMode={resolvedTheme === "dark" ? "dark" : "light"}
          nodesDraggable={false}
          nodesConnectable={false}
          onNodeClick={(_, node) => router.push(`/assets/${node.id}`)}
          minZoom={0.1}
          fitView
        >
          <Background />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>

      {failure && <ErrorMessage error={failure} />}
      <div className="overflow-x-auto rounded-lg border bg-card">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Connections</caption>
          <thead className="border-b bg-muted text-muted-foreground">
            <tr>
              {["From", "To", "Type", "Status", "Data", ""].map((heading, index) => (
                <th key={index} className="px-3 py-2 font-medium">
                  {heading}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.edges.map((edge) => (
              <tr key={edge.id} className="border-b last:border-0">
                <td className="px-3 py-2">{device(edge.source_asset_id, edge.source_port)}</td>
                <td className="px-3 py-2">{device(edge.destination_asset_id, edge.destination_port)}</td>
                <td className="px-3 py-2">{label(edge.relationship_type)}</td>
                <td className="px-3 py-2">
                  <Badge tone={edge.verification_status === "inferred" ? "neutral" : "good"}>
                    {label(edge.verification_status)}
                  </Badge>
                </td>
                <td className="px-3 py-2">
                  <FreshnessBadge value={edge.freshness} since={edge.last_seen_at} />
                </td>
                <td className="space-x-2 whitespace-nowrap px-3 py-2 text-right">
                  {mayReview && edge.verification_status === "inferred" && (
                    <>
                      <Button size="sm" variant="outline" disabled={busy} onClick={() => review(edge.id, "verified")}>
                        Confirm
                      </Button>
                      <Button size="sm" variant="destructive" disabled={busy} onClick={() => review(edge.id, "rejected")}>
                        Reject
                      </Button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data.edges.length === 0 && <Empty>No connections are known.</Empty>}
      </div>
    </div>
  );
}
