import { Badge } from "@/components/ui";
import type { Freshness, Integration } from "@/lib/api";
import { label } from "@/lib/labels";
import { formatDate } from "@/lib/utils";

/** Says in words, not only with color, how far the information can be trusted. */
export function FreshnessBadge({ value, since }: { value: Freshness; since: string | null }) {
  const text = { current: "Current", stale: "Stale", unknown: "Never confirmed" }[value];
  return (
    <span title={since ? `Last seen ${formatDate(since)}` : undefined}>
      <Badge tone={value === "current" ? "good" : value === "stale" ? "off" : "neutral"}>{text}</Badge>
    </span>
  );
}

/** Used for severities and risk levels. */
export function LevelBadge({ value, provisional }: { value: string | null; provisional?: boolean | null }) {
  const tone = value === "critical" || value === "high" ? "off" : "neutral";
  return (
    <span title={provisional ? "Provisional: some evidence is missing" : undefined}>
      <Badge tone={tone}>
        {value ? label(value) : "Not rated"}
        {provisional && value && " (provisional)"}
      </Badge>
    </span>
  );
}

export function HealthBadge({ value }: { value: Integration["health"] }) {
  const tone = value === "healthy" ? "good" : value === "failing" || value === "stale" ? "off" : "neutral";
  return <Badge tone={tone}>{value === "pending" ? "Not synchronized yet" : label(value)}</Badge>;
}
